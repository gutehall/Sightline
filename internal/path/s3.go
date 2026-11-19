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

// service is an AWS service a subnet's path is judged for. S3 is the v1 path; KMS, Secrets Manager,
// and DynamoDB follow decision 0007.
type service struct {
	name    string   // the resource of the path finding, and the action's suffix: reach-<name>
	label   string   // how evidence names the service
	suffix  string   // an endpoint's service name ends with this
	gateway bool     // the service has gateway endpoints
	actions []string // what an endpoint policy must allow
	arn     string   // the resource an endpoint policy is judged against
}

var (
	s3Svc      = service{"s3", "S3", ".s3", true, []string{"s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:ListBucket"}, "arn:aws:s3:::*"}
	kmsSvc     = service{"kms", "KMS", ".kms", false, []string{"kms:Decrypt", "kms:Encrypt", "kms:GenerateDataKey"}, "arn:aws:kms:*:*:key/*"}
	secretsSvc = service{"secretsmanager", "Secrets Manager", ".secretsmanager", false, []string{"secretsmanager:GetSecretValue"}, "arn:aws:secretsmanager:*:*:secret:*"}
	dynamoSvc  = service{"dynamodb", "DynamoDB", ".dynamodb", true, []string{"dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:DeleteItem", "dynamodb:Query", "dynamodb:Scan"}, "arn:aws:dynamodb:*:*:table/*"}
)

type index struct {
	svc         service // the service this index judges paths to
	subnets     []graph.Resource
	tables      map[string]graph.Resource // by id and by address
	routes      map[string][]graph.Resource
	endpoints   map[string]graph.Resource
	nats        map[string]graph.Resource
	igws        map[string]graph.Resource
	subnetBy    map[string]graph.Resource
	acls        []graph.Resource // modeled network ACLs
	ifaceEPs    []graph.Resource
	sgs         map[string]graph.Resource
	prefixLists map[string]graph.Resource // by id and by address
	sgRules     map[string][]graph.SGRule

	tgws       map[string]graph.Resource
	tgwAtts    map[string]graph.Resource
	tgwAttList []graph.Resource // Transit Gateway attachments in graph order for deterministic lookup
	tgwTables  map[string]graph.Resource
	tgwRoutes  map[string][]graph.Resource // by Transit Gateway route table
	tgwOpaque  bool                        // the plan has Transit Gateway attachments of kinds the model does not read
}

func build(g *graph.Graph) *index {
	ix := &index{
		svc:       s3Svc,
		tables:    map[string]graph.Resource{},
		routes:    map[string][]graph.Resource{},
		endpoints: map[string]graph.Resource{},
		nats:      map[string]graph.Resource{},
		igws:      map[string]graph.Resource{},
		subnetBy:  map[string]graph.Resource{},

		sgs:         map[string]graph.Resource{},
		prefixLists: map[string]graph.Resource{},
		sgRules:     map[string][]graph.SGRule{},

		tgws:      map[string]graph.Resource{},
		tgwAtts:   map[string]graph.Resource{},
		tgwTables: map[string]graph.Resource{},
		tgwRoutes: map[string][]graph.Resource{},
	}
	for _, sk := range g.Skipped {
		t := strings.ToLower(sk.Type)
		if strings.Contains(t, "transit_gateway") || strings.Contains(t, "transitgateway") ||
			strings.Contains(t, "vpn") || strings.HasPrefix(t, "aws_dx_") || strings.Contains(t, "direct_connect") || strings.Contains(t, "directconnect") {
			ix.tgwOpaque = true
		}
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
		case graph.TypeNetworkACL:
			ix.acls = append(ix.acls, r)
		case graph.TypeVPCInterfaceEndpoint:
			ix.ifaceEPs = append(ix.ifaceEPs, r)
		case graph.TypeSecurityGroup:
			put(ix.sgs, r)
		case graph.TypePrefixList:
			put(ix.prefixLists, r)
		case graph.TypeTransitGateway:
			put(ix.tgws, r)
		case graph.TypeTransitGatewayAttachment:
			put(ix.tgwAtts, r)
			ix.tgwAttList = append(ix.tgwAttList, r)
		case graph.TypeTransitGatewayRouteTable:
			put(ix.tgwTables, r)
		}
	}
	for _, r := range g.Resources {
		if r.Change == "delete" {
			continue
		}
		switch r.Type {
		case graph.TypeRoute:
			ix.routes[r.RouteTable] = append(ix.routes[r.RouteTable], r)
		case graph.TypeTransitGatewayRoute:
			ix.tgwRoutes[r.RouteTable] = append(ix.tgwRoutes[r.RouteTable], r)
		case graph.TypeSecurityGroupRule:
			if r.Rule != nil {
				ix.sgRules[r.SecurityGroup] = append(ix.sgRules[r.SecurityGroup], *r.Rule)
			}
		}
	}
	return ix
}

// EvaluateS3Reach gives one finding per subnet in the graph: reachable, unreachable, or unknown.
// Evidence is the hop list. For unreachable, the last entry is "missing:<hop>"; for unknown, it is
// "unknown:<why>". A resource the plan deletes is not part of the result.
func EvaluateS3Reach(g *graph.Graph) []verdict.Finding {
	return evaluateServices(g, s3Svc)
}

// EvaluateServiceReach gives one finding per subnet for each of KMS, Secrets Manager, and DynamoDB,
// in the same shape as EvaluateS3Reach (decision 0007).
func EvaluateServiceReach(g *graph.Graph) []verdict.Finding {
	return evaluateServices(g, kmsSvc, secretsSvc, dynamoSvc)
}

// EvaluateAll evaluates reachability for S3, KMS, Secrets Manager, and DynamoDB using a single
// graph index build.
func EvaluateAll(g *graph.Graph) []verdict.Finding {
	return evaluateServices(g, s3Svc, kmsSvc, secretsSvc, dynamoSvc)
}

func evaluateServices(g *graph.Graph, svcs ...service) []verdict.Finding {
	ix := build(g)
	unmodeled := unmodeledACLs(g)
	var out []verdict.Finding
	for _, svc := range svcs {
		ix.svc = svc
		for _, s := range ix.subnets {
			result, evidence := ix.reach(s)
			// A network ACL can only deny, so it cannot make an unreachable path reachable. It can turn a
			// proved-reachable path into one the review cannot prove, or into a proved-blocked one.
			if result == verdict.Reachable {
				if len(unmodeled) > 0 {
					// An ACL resource the model does not read keeps the v1 rule.
					result = verdict.Unknown
					for _, a := range unmodeled {
						evidence = append(evidence, "unknown:network ACL "+a+" is not modeled")
					}
				} else if len(ix.acls) > 0 {
					result, evidence = ix.applyACLs(evidence)
				}
			}
			// Unknown is never stored as reachable.
			if result == verdict.Reachable && hasUnknown(evidence) {
				result = verdict.Unknown
			}
			out = append(out, verdict.Finding{
				ID:       fmt.Sprintf("path:%s:reach-%s:%s", s.Address, svc.name, svc.name),
				Kind:     verdict.KindPath,
				Subject:  s.Address,
				Action:   "reach-" + svc.name,
				Resource: svc.name,
				Result:   result,
				Evidence: evidence,
			})
		}
	}
	verdict.Sort(out)
	return out
}

func (ix *index) reachBase(s graph.Resource) (string, []string) {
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
	if r, ok := ix.unmodeledRoute(routes); ok {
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
		if !ix.svc.gateway || !strings.HasSuffix(ep.Service, ix.svc.suffix) {
			continue // an endpoint for another service
		}
		hops = append(hops, "route:"+r.Address)
		switch m, why := ix.endpointPolicy(ep); m {
		case policy.No:
			return verdict.Unreachable, append(hops, "gateway-endpoint:"+ep.Address, "blocked:gateway "+why)
		case policy.Maybe:
			return verdict.Unknown, append(hops, "gateway-endpoint:"+ep.Address, "unknown:gateway "+why)
		}
		return verdict.Reachable, append(hops, "gateway-endpoint:"+ep.Address)
	}

	def, hasDefault := defaultRouteOf(routes)
	if !hasDefault {
		switch {
		case ix.svc.name == s3Svc.name:
		case ix.svc.gateway:
			return verdict.Unreachable, append(hops, "missing:route to "+ix.svc.label+" (no gateway endpoint route for "+ix.svc.label+" and no default route)")
		default:
			return verdict.Unreachable, append(hops, "missing:route to "+ix.svc.label+" (no default route, and a gateway endpoint does not serve "+ix.svc.label+")")
		}
		return verdict.Unreachable, append(hops, "missing:route to S3 (no gateway endpoint route for S3 and no default route)")
	}
	hops = append(hops, "route:"+def.Address)
	switch def.TargetKind {
	case graph.TargetNATGateway:
		return ix.viaNAT(def, hops)
	case graph.TargetTransitGateway:
		return ix.viaTGW(s, def, hops)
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
	if r, ok := ix.unmodeledRoute(ix.routesOf(nrt)); ok {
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
func (ix *index) unmodeledRoute(routes []graph.Resource) (graph.Resource, bool) {
	for _, r := range routes {
		unmodeled := r.TargetKind == graph.TargetOther || r.TargetKind == graph.TargetTransitGateway
		if unmodeled && r.Destination != defaultRoute && !ix.privateRoute(r.Destination) {
			return r, true
		}
	}
	return graph.Resource{}, false
}

// privateRoute reports whether a route's destination is inside private address space. A destination
// that names a prefix list is private only when the plan states the list's CIDRs and every one is
// IPv4 private address space. A list the plan does not state, an AWS-managed list, or a list with
// no CIDRs is not private: the route could carry S3 traffic.
func (ix *index) privateRoute(dest string) bool {
	if privateDestination(dest) {
		return true
	}
	ps, ok := ix.prefixCIDRs(dest)
	if !ok {
		return false
	}
	for _, p := range ps {
		if !p.Addr().Is4() || !privateDestination(p.String()) {
			return false
		}
	}
	return true
}

// prefixCIDRs returns the prefixes the plan states for a prefix list, found by id or address. ok is
// false when the plan does not hold the list, states no CIDR for it, or states one that is not a CIDR.
func (ix *index) prefixCIDRs(id string) ([]netip.Prefix, bool) {
	pl, found := ix.prefixLists[id]
	if !found || len(pl.CIDRs) == 0 {
		return nil, false
	}
	out := make([]netip.Prefix, 0, len(pl.CIDRs))
	for _, c := range pl.CIDRs {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			return nil, false
		}
		out = append(out, p)
	}
	return out, true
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
	if r.TargetKind == graph.TargetTransitGateway {
		what = "a Transit Gateway"
	}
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

// unmodeledACLs lists the network ACL resources the plan carries that the model does not read.
// The loader names them in the skipped list. A network ACL it does read is a node and is judged by
// applyACLs.
func unmodeledACLs(g *graph.Graph) []string {
	var out []string
	for _, s := range g.Skipped {
		t := strings.ToLower(s.Type)
		if strings.Contains(t, "network_acl") || strings.Contains(t, "networkacl") {
			out = append(out, s.Address)
		}
	}
	return out
}

// endpointPolicy judges an endpoint's policy for the actions of the service the path proves, with the policy
// engine. Yes means every action is allowed, No means a Deny covers every action, and Maybe means the
// policy allows only some of them, denies only some, or has a Condition or Principal that the graph
// cannot decide. An endpoint with no policy has the default full access.
//
// The endpoint's own id and VPC are known to the graph, so a Condition on aws:SourceVpce or
// aws:SourceVpc is decided from them. The principal is any caller, so the principal's account is not known.
func (ix *index) endpointPolicy(ep graph.Resource) (policy.Match, string) {
	svc := ix.svc
	if len(ep.Policy) == 0 {
		return policy.Yes, ""
	}
	sts, err := policy.Parse(ep.Policy, ep.Address)
	if err != nil {
		return policy.Maybe, "endpoint policy could not be read"
	}
	f := policy.Facts{SourceVpce: ep.ID, SourceVpc: ep.VPCID}
	if p := strings.Split(ep.Service, "."); len(p) == 4 && p[0] == "com" && p[1] == "amazonaws" && !strings.Contains(p[2], "$") {
		f.RequestedRegion = p[2]
	}
	all := svc.arn
	allowed, denied, deniedSome := 0, 0, false
	undecided := false
	for _, act := range svc.actions {
		allow, deny := false, false
		for _, s := range sts {
			pm := policy.Maybe
			if (s.AnyPrincipal || policy.ContainsStar(s.AWS)) && !s.NotPrincipal {
				pm = policy.Yes
			}
			m := s.AppliesWith(f, s.Action(act), s.Resource(all), pm)
			switch {
			case s.Effect == "Deny" && m == policy.Yes:
				deny = true
			case s.Effect == "Deny" && m == policy.Maybe:
				deniedSome = true
			case s.Effect == "Allow" && m == policy.Yes:
				allow = true
			case s.Effect == "Allow" && m == policy.Maybe:
				undecided = true
			}
		}
		if deny {
			denied++
		}
		if allow {
			allowed++
		}
	}
	switch {
	case denied == len(svc.actions):
		return policy.No, "endpoint policy denies the " + svc.label + " actions"
	case denied > 0 || deniedSome:
		return policy.Maybe, "endpoint policy has a Deny that covers only some of the " + svc.label + " actions or that cannot be decided"
	case allowed == len(svc.actions):
		return policy.Yes, ""
	case undecided:
		return policy.Maybe, "endpoint policy has a Condition or Principal that cannot be decided offline"
	}
	return policy.Maybe, "endpoint policy does not allow every " + svc.label + " action the path needs"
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

// viaTGW follows a default route to a Transit Gateway: the subnet's VPC attachment, the Transit
// Gateway route table that attachment is associated with, that table's default route, and the
// egress attachment it names. The path continues from a subnet of the egress attachment, which
// must reach the internet through a NAT gateway and an internet gateway. A gateway endpoint on the
// way does not count: gateway endpoints do not serve traffic that arrives through a Transit
// Gateway. Whatever the plan does not describe leaves the result unknown.
func (ix *index) viaTGW(src graph.Resource, def graph.Resource, hops []string) (string, []string) {
	tgw, ok := ix.tgws[def.Target]
	if !ok {
		return verdict.Unknown, append(hops, "unknown:Transit Gateway "+def.Target+" is not in the plan")
	}
	hops = append(hops, "transit-gateway:"+tgw.Address)
	if src.VPCID == "" {
		return verdict.Unknown, append(hops, "unknown:the subnet's VPC is not in the plan, so its Transit Gateway attachment cannot be found")
	}
	att, ok := ix.attachmentOf(tgw, src.VPCID)
	if !ok {
		return verdict.Unknown, append(hops, "unknown:no attachment of VPC "+src.VPCID+" to the Transit Gateway is in the plan")
	}
	hops = append(hops, "tgw-attachment:"+att.Address)

	if att.RouteTable == "" {
		if tgw.DefaultAssociation != nil && !*tgw.DefaultAssociation {
			return verdict.Unreachable, append(hops, "missing:association of the attachment with a Transit Gateway route table (the default association is disabled)")
		}
		return verdict.Unknown, append(hops, "unknown:the attachment uses the Transit Gateway's default route table, which the plan does not describe")
	}
	rt, ok := ix.tgwTables[att.RouteTable]
	if !ok {
		return verdict.Unknown, append(hops, "unknown:Transit Gateway route table "+att.RouteTable+" is not in the plan")
	}
	hops = append(hops, "tgw-route-table:"+rt.Address)

	var route graph.Resource
	found := false
	for _, k := range []string{rt.ID, rt.Address} {
		for _, r := range ix.tgwRoutes[k] {
			if r.Destination == defaultRoute {
				route, found = r, true
			}
		}
	}
	if !found {
		if ix.tgwOpaque {
			return verdict.Unknown, append(hops, "unknown:the plan has Transit Gateway attachments of kinds that are not modeled (peering, VPN, Direct Connect) which may add routes")
		}
		return verdict.Unreachable, append(hops, "missing:default route in the Transit Gateway route table")
	}
	hops = append(hops, "tgw-route:"+route.Address)
	if route.Blackhole {
		return verdict.Unreachable, append(hops, "missing:the default route in the Transit Gateway route table is a blackhole")
	}
	egress, ok := ix.tgwAtts[route.Attachment]
	if !ok {
		return verdict.Unknown, append(hops, "unknown:the route's attachment "+route.Attachment+" is not in the plan")
	}
	hops = append(hops, "tgw-attachment:"+egress.Address)
	if len(egress.Subnets) == 0 {
		return verdict.Unknown, append(hops, "unknown:the egress attachment's subnets are not in the plan")
	}

	results := map[string]int{}
	evidence := hops
	for _, id := range egress.Subnets {
		sub, ok := ix.subnetBy[id]
		if !ok {
			results[verdict.Unknown]++
			evidence = append(evidence, "unknown:egress subnet "+id+" is not in the plan")
			continue
		}
		r, ev := ix.egressSubnet(sub)
		results[r]++
		evidence = append(evidence, ev...)
	}
	switch {
	case results[verdict.Reachable] == len(egress.Subnets):
		return verdict.Reachable, evidence
	case results[verdict.Unreachable] == len(egress.Subnets):
		return verdict.Unreachable, evidence
	}
	if !hasUnknown(evidence) {
		evidence = append(evidence, "unknown:the egress attachment's subnets do not all reach S3")
	}
	return verdict.Unknown, evidence
}

func (ix *index) attachmentOf(tgw graph.Resource, vpc string) (graph.Resource, bool) {
	for _, a := range ix.tgwAttList {
		if (a.TransitGateway == tgw.ID || a.TransitGateway == tgw.Address) && a.VPCID == vpc {
			return a, true
		}
	}
	return graph.Resource{}, false
}

// egressSubnet follows traffic that arrived through a Transit Gateway into a subnet of the egress
// VPC: its default route must go to a NAT gateway whose subnet routes to an internet gateway.
func (ix *index) egressSubnet(sub graph.Resource) (string, []string) {
	hops := []string{"egress-subnet:" + sub.Address}
	if sub.RouteTable == "" {
		return verdict.Unknown, append(hops, "unknown:the egress subnet has no route table in the plan")
	}
	rt, ok := ix.tables[sub.RouteTable]
	if !ok {
		return verdict.Unknown, append(hops, "unknown:route table "+sub.RouteTable+" is not in the plan")
	}
	hops = append(hops, "route-table:"+rt.Address)
	routes := ix.routesOf(rt)
	for _, r := range routes {
		if r.TargetKind == graph.TargetGatewayEndpoint {
			hops = append(hops, "note:gateway endpoint "+r.Target+" does not serve traffic that arrives through a Transit Gateway")
			break
		}
	}
	if r, ok := ix.unmodeledRoute(routes); ok {
		return verdict.Unknown, append(hops, "route:"+r.Address, "unknown:"+unmodeledReason(r))
	}
	def, ok := defaultRouteOf(routes)
	if !ok {
		return verdict.Unreachable, append(hops, "missing:default route in the egress subnet's route table")
	}
	hops = append(hops, "route:"+def.Address)
	switch def.TargetKind {
	case graph.TargetNATGateway:
		return ix.viaNAT(def, hops)
	case graph.TargetTransitGateway:
		return verdict.Unknown, append(hops, "unknown:a second Transit Gateway hop is not modeled")
	}
	return verdict.Unknown, append(hops, "unknown:"+unmodeledReason(def))
}
