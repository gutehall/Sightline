// Package path proves, from the graph, whether a subnet can reach S3.
//
// v1 has two ways in: a gateway endpoint route to S3, and a default route to a NAT gateway whose
// own subnet routes to an internet gateway. Anything else that could carry the traffic is not
// modeled, and the result is unknown. Unknown is never reachable.
package path

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/gutehall/Sightline/internal/graph"
	"github.com/gutehall/Sightline/internal/policy"
	"github.com/gutehall/Sightline/internal/verdict"
)

// Action and Resource name the path check in a finding.
const (
	Action   = "reach-s3"
	Resource = "s3"
)

const defaultRoute = "0.0.0.0/0"

type index struct {
	subnets   []graph.Resource
	tables    map[string]graph.Resource // by id and by address
	routes    map[string][]graph.Resource
	endpoints map[string]graph.Resource
	nats      map[string]graph.Resource
	igws      map[string]graph.Resource
	subnetBy  map[string]graph.Resource
}

func build(g *graph.Graph) *index {
	ix := &index{
		tables:    map[string]graph.Resource{},
		routes:    map[string][]graph.Resource{},
		endpoints: map[string]graph.Resource{},
		nats:      map[string]graph.Resource{},
		igws:      map[string]graph.Resource{},
		subnetBy:  map[string]graph.Resource{},
	}
	put := func(m map[string]graph.Resource, r graph.Resource) {
		for _, k := range []string{r.ID, r.Address} {
			if k != "" {
				m[k] = r
			}
		}
	}
	for _, r := range g.Resources {
		if r.Change == "delete" {
			continue
		}
		switch r.Type {
		case graph.TypeSubnet:
			ix.subnets = append(ix.subnets, r)
			put(ix.subnetBy, r)
		case graph.TypeRouteTable:
			put(ix.tables, r)
		case graph.TypeVPCGatewayEndpoint:
			put(ix.endpoints, r)
		case graph.TypeNATGateway:
			put(ix.nats, r)
		case graph.TypeInternetGateway:
			put(ix.igws, r)
		}
	}
	for _, r := range g.Resources {
		if r.Change != "delete" && r.Type == graph.TypeRoute {
			ix.routes[r.RouteTable] = append(ix.routes[r.RouteTable], r)
		}
	}
	return ix
}

// EvaluateS3Reach gives one finding per subnet in the graph: reachable, unreachable, or unknown.
// Evidence is the hop list. For unreachable, the last entry is "missing:<hop>"; for unknown, it is
// "unknown:<why>". A resource the plan deletes is not part of the result.
func EvaluateS3Reach(g *graph.Graph) []verdict.Finding {
	ix := build(g)
	acls := networkACLs(g)
	var out []verdict.Finding
	for _, s := range ix.subnets {
		result, evidence := ix.reach(s)
		// A network ACL can only deny, so it cannot make an unreachable path reachable. It can
		// turn a proved-reachable path into one the review cannot prove.
		if result == verdict.Reachable && len(acls) > 0 {
			result = verdict.Unknown
			for _, a := range acls {
				evidence = append(evidence, "unknown:network ACL "+a+" is not modeled")
			}
		}
		// Unknown is never stored as reachable.
		if result == verdict.Reachable && hasUnknown(evidence) {
			result = verdict.Unknown
		}
		out = append(out, verdict.Finding{
			ID:       fmt.Sprintf("path:%s:%s:%s", s.Address, Action, Resource),
			Kind:     verdict.KindPath,
			Subject:  s.Address,
			Action:   Action,
			Resource: Resource,
			Result:   result,
			Evidence: evidence,
		})
	}
	verdict.Sort(out)
	return out
}

func (ix *index) reach(s graph.Resource) (string, []string) {
	hops := []string{"subnet:" + s.Address}
	if s.RouteTable == "" {
		// No explicit association: the subnet uses the VPC main route table, which the plan does not show.
		return verdict.Unknown, append(hops, "unknown:subnet has no route table in the plan; the VPC main route table is not modeled")
	}
	rt, ok := ix.tables[s.RouteTable]
	if !ok {
		return verdict.Unknown, append(hops, "unknown:route table "+s.RouteTable+" is not in the plan")
	}
	hops = append(hops, "route-table:"+rt.Address)

	routes := ix.routesOf(rt)

	// A route to something the model does not understand (Transit Gateway, peering, a network
	// interface, ...) could carry S3 traffic unless its destination is private address space.
	if r, ok := unmodeledRoute(routes); ok {
		return verdict.Unknown, append(hops, "route:"+r.Address, "unknown:"+unmodeledReason(r))
	}

	// A gateway endpoint route to S3 is the more specific route and wins over the default route.
	for _, r := range routes {
		if r.TargetKind != graph.TargetGatewayEndpoint {
			continue
		}
		ep, ok := ix.endpoints[r.Target]
		if !ok {
			return verdict.Unknown, append(hops, "route:"+r.Address, "unknown:endpoint "+r.Target+" is not in the plan; it may be an interface endpoint or a firewall, which are not modeled")
		}
		if !strings.HasSuffix(ep.Service, ".s3") {
			continue // an endpoint for another service
		}
		hops = append(hops, "route:"+r.Address)
		switch full, why := endpointPolicy(ep); {
		case !full:
			return verdict.Unknown, append(hops, "gateway-endpoint:"+ep.Address, "unknown:"+why)
		}
		return verdict.Reachable, append(hops, "gateway-endpoint:"+ep.Address)
	}

	def, hasDefault := defaultRouteOf(routes)
	if !hasDefault {
		return verdict.Unreachable, append(hops, "missing:route to S3 (no gateway endpoint route for S3 and no default route)")
	}
	hops = append(hops, "route:"+def.Address)
	switch def.TargetKind {
	case graph.TargetNATGateway:
		return ix.viaNAT(def, hops)
	case graph.TargetInternetGateway:
		if _, ok := ix.igws[def.Target]; !ok {
			return verdict.Unknown, append(hops, "unknown:internet gateway "+def.Target+" is not in the plan")
		}
		return verdict.Unknown, append(hops, "internet-gateway:"+def.Target, "unknown:a public IP for the workload is not modeled")
	}
	return verdict.Unknown, append(hops, "unknown:"+unmodeledReason(def))
}

func (ix *index) viaNAT(def graph.Resource, hops []string) (string, []string) {
	nat, ok := ix.nats[def.Target]
	if !ok {
		return verdict.Unknown, append(hops, "unknown:NAT gateway "+def.Target+" is not in the plan")
	}
	hops = append(hops, "nat-gateway:"+nat.Address)
	ns, ok := ix.subnetBy[nat.Subnet]
	if !ok {
		return verdict.Unknown, append(hops, "unknown:NAT gateway subnet "+nat.Subnet+" is not in the plan")
	}
	hops = append(hops, "subnet:"+ns.Address)
	if ns.RouteTable == "" {
		return verdict.Unknown, append(hops, "unknown:NAT subnet has no route table in the plan")
	}
	nrt, ok := ix.tables[ns.RouteTable]
	if !ok {
		return verdict.Unknown, append(hops, "unknown:route table "+ns.RouteTable+" is not in the plan")
	}
	hops = append(hops, "route-table:"+nrt.Address)
	if r, ok := unmodeledRoute(ix.routesOf(nrt)); ok {
		return verdict.Unknown, append(hops, "route:"+r.Address, "unknown:"+unmodeledReason(r))
	}
	nd, ok := defaultRouteOf(ix.routesOf(nrt))
	if !ok {
		return verdict.Unreachable, append(hops, "missing:default route in the NAT gateway's route table")
	}
	hops = append(hops, "route:"+nd.Address)
	if nd.TargetKind != graph.TargetInternetGateway {
		return verdict.Unknown, append(hops, "unknown:the NAT subnet's "+unmodeledReason(nd))
	}
	igw, ok := ix.igws[nd.Target]
	if !ok {
		return verdict.Unknown, append(hops, "unknown:internet gateway "+nd.Target+" is not in the plan")
	}
	return verdict.Reachable, append(hops, "internet-gateway:"+igw.Address)
}

func (ix *index) routesOf(rt graph.Resource) []graph.Resource {
	seen := map[string]bool{}
	var out []graph.Resource
	for _, k := range []string{rt.ID, rt.Address} {
		for _, r := range ix.routes[k] {
			if !seen[r.Address] {
				seen[r.Address] = true
				out = append(out, r)
			}
		}
	}
	return out
}

func defaultRouteOf(routes []graph.Resource) (graph.Resource, bool) {
	for _, r := range routes {
		if r.Destination == defaultRoute {
			return r, true
		}
	}
	return graph.Resource{}, false
}

// unmodeledRoute returns the first non-default route to a target the model does not understand
// whose destination is not private address space. A default route to such a target is judged by
// the default-route logic, which runs only when no gateway endpoint route for S3 wins.
func unmodeledRoute(routes []graph.Resource) (graph.Resource, bool) {
	for _, r := range routes {
		if r.TargetKind == graph.TargetOther && r.Destination != defaultRoute && !privateDestination(r.Destination) {
			return r, true
		}
	}
	return graph.Resource{}, false
}

// privateDestination reports whether a destination CIDR is inside private address space, which
// S3's public endpoints are never in.
func privateDestination(dest string) bool {
	p, err := netip.ParsePrefix(dest)
	if err != nil {
		return false
	}
	for _, private := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"} {
		if netip.MustParsePrefix(private).Contains(p.Addr()) && p.Bits() >= netip.MustParsePrefix(private).Bits() {
			return true
		}
	}
	return false
}

// unmodeledReason names a route target the model does not understand.
func unmodeledReason(r graph.Resource) string {
	what := "a target"
	switch t := r.Target; {
	case strings.HasPrefix(t, "tgw-"):
		what = "a Transit Gateway"
	case strings.HasPrefix(t, "pcx-"):
		what = "a VPC peering connection"
	case strings.HasPrefix(t, "eni-"), strings.HasPrefix(t, "i-"):
		what = "a network interface or instance"
	case strings.HasPrefix(t, "vgw-"):
		what = "a virtual private gateway"
	case strings.HasPrefix(t, "eigw-"):
		what = "an egress-only internet gateway"
	}
	id := r.Target
	if id == "" {
		id = "(unknown target)"
	}
	return "route to " + what + " " + id + " is not modeled"
}

func hasUnknown(evidence []string) bool {
	for _, e := range evidence {
		if strings.HasPrefix(e, "unknown:") {
			return true
		}
	}
	return false
}

// networkACLs lists the network ACL resources the plan carries. They are outside the v1 set, so
// the loader names them in the skipped list.
func networkACLs(g *graph.Graph) []string {
	var out []string
	for _, s := range g.Skipped {
		t := strings.ToLower(s.Type)
		if strings.Contains(t, "network_acl") || strings.Contains(t, "networkacl") {
			out = append(out, s.Address)
		}
	}
	return out
}

// endpointPolicy reports whether the endpoint's policy is the default full access. A custom
// policy is not evaluated in v1, so the path through it is unknown.
func endpointPolicy(ep graph.Resource) (full bool, why string) {
	if len(ep.Policy) == 0 {
		return true, ""
	}
	sts, err := policy.Parse(ep.Policy, ep.Address)
	if err != nil {
		return false, "gateway endpoint policy could not be read"
	}
	allowAll := false
	for _, s := range sts {
		switch {
		case s.Effect == "Deny" || s.HasCondition || s.NotPrincipal:
			return false, "gateway endpoint policy is not evaluated"
		case s.Action("s3:GetObject") == policy.Yes && s.Action("s3:PutObject") == policy.Yes &&
			s.Action("s3:DeleteObject") == policy.Yes && s.Action("s3:ListBucket") == policy.Yes &&
			s.Resource("arn:aws:s3:::*") == policy.Yes && (s.AnyPrincipal || containsStar(s.AWS)):
			allowAll = true
		}
	}
	if !allowAll {
		return false, "gateway endpoint policy is not evaluated"
	}
	return true, ""
}

func containsStar(l []string) bool {
	for _, s := range l {
		if s == "*" {
			return true
		}
	}
	return false
}

// InternetSubnet is a subnet whose own route table has a route to an internet gateway.
type InternetSubnet struct {
	Subnet string // subnet address
	Route  string // route address
}

// InternetFacing lists subnets whose route table has a route to an internet gateway, in graph order.
func InternetFacing(g *graph.Graph) []InternetSubnet {
	ix := build(g)
	var out []InternetSubnet
	for _, s := range ix.subnets {
		rt, ok := ix.tables[s.RouteTable]
		if !ok {
			continue
		}
		for _, r := range ix.routesOf(rt) {
			if r.TargetKind == graph.TargetInternetGateway {
				out = append(out, InternetSubnet{Subnet: s.Address, Route: r.Address})
				break
			}
		}
	}
	return out
}
