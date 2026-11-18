// Package live resolves hops the plan leaves unknown by reading the account, when the engineer asks.
//
// This package has no AWS SDK and makes no network call. It talks to an API interface, and only the
// separate sightline-live binary (the live/ module) supplies an implementation that calls AWS. The
// default sightline binary has no implementation, so it cannot make a call.
//
// The read is additive. Enrich adds nodes the plan does not contain (a managed policy, a route table,
// a gateway) to the graph before the engines run; it never changes or removes what the plan states.
// A call that fails, is denied, or has no credentials adds nothing, so the hop stays unknown, and the
// failure is named in the report. Nothing it adds can turn an unknown into a reachable by itself: the
// engines still have to prove the path from what is now in the graph.
//
// Only well-formed resource ids and policy ARNs from the graph are sent. Nothing from the plan beyond
// those ids leaves the machine, and the plan file is never uploaded.
package live

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/gutehall/Sightline/internal/graph"
	"github.com/gutehall/Sightline/internal/loader"
	"github.com/gutehall/Sightline/internal/policy"
)

// Errors an API implementation returns, so a gap can say why without echoing the service's message.
var (
	ErrDenied        = errors.New("access denied")
	ErrNoCredentials = errors.New("no credentials")
	ErrNotFound      = errors.New("not found")
	ErrNoRegion      = errors.New("no region")
)

// API is everything the live read can ask AWS. Every method is a read: a get or a describe. There is
// no method that writes, so there is nothing to call that could.
type API interface {
	// ManagedPolicy returns the default version's document of a managed policy.
	ManagedPolicy(ctx context.Context, arn string) (graph.RawPolicy, error)
	// RouteTableFor returns the route table a subnet uses: its explicit association, or the VPC's main
	// route table. An empty subnetID asks for the main route table only.
	RouteTableFor(ctx context.Context, subnetID, vpcID string) (RouteTable, error)
	Subnet(ctx context.Context, id string) (SubnetInfo, error)
	InternetGateway(ctx context.Context, id string) (IGWInfo, error)
	NATGateway(ctx context.Context, id string) (NATInfo, error)
	VPCEndpoint(ctx context.Context, id string) (EndpointInfo, error)
}

// RouteTable is a route table as AWS describes it.
type RouteTable struct {
	ID     string
	VPCID  string
	Routes []Route
}

// Route is one route. TargetKind is one of the graph's route target kinds.
type Route struct {
	Destination string
	TargetKind  string
	Target      string
}

type (
	SubnetInfo struct{ ID, VPCID, CIDR, AZ string }
	IGWInfo    struct{ ID, VPCID string }
	NATInfo    struct{ ID, SubnetID string }
	// EndpointInfo is a VPC endpoint. Type is "Gateway" or "Interface".
	EndpointInfo struct {
		ID, VPCID, Type, Service string
		RouteTables              []string
		Policy                   graph.RawPolicy
	}
)

// Gap is a hop the live read could not resolve, and why.
type Gap struct {
	What   string
	Reason string
}

// Report says what the live read did.
type Report struct {
	Resolved []string
	Gaps     []Gap
	Calls    int
}

// MaxCalls bounds how many API calls one review makes.
const MaxCalls = 100

const rounds = 4

var (
	idPattern  = regexp.MustCompile(`^(subnet|vpc|rtb|igw|nat|vpce)-[0-9a-f]{8,17}$`)
	arnPattern = regexp.MustCompile(`^arn:aws(-[a-z]+)*:iam::(aws|[0-9]{12}):policy/[A-Za-z0-9+=,.@_/-]{1,512}$`)
)

// Reason gives a short, fixed description of a failure. It never includes the service's own message.
func Reason(err error) string {
	switch {
	case errors.Is(err, ErrDenied):
		return "access denied"
	case errors.Is(err, ErrNoCredentials):
		return "no credentials"
	case errors.Is(err, ErrNotFound):
		return "not found"
	case errors.Is(err, ErrNoRegion):
		return "no region"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return "timed out"
	}
	return "request failed"
}

type enricher struct {
	g     *graph.Graph
	api   API
	rep   *Report
	asked map[string]bool
	have  map[string]bool // node addresses added
}

// Enrich reads the account for the hops the graph leaves open and adds what it finds. See the
// package comment for what that does and does not do.
func Enrich(ctx context.Context, g *graph.Graph, api API) *Report {
	e := &enricher{g: g, api: api, rep: &Report{}, asked: map[string]bool{}, have: map[string]bool{}}
	e.policies(ctx)
	e.subnetRouteTables(ctx)
	for i := 0; i < rounds; i++ {
		if !e.routeTargets(ctx) {
			break
		}
	}
	sort.Slice(e.rep.Gaps, func(i, j int) bool { return e.rep.Gaps[i].What < e.rep.Gaps[j].What })
	return e.rep
}

// ask reports whether a call for this key may be made now. Each distinct thing is asked once, and the
// total is bounded.
func (e *enricher) ask(key string) bool {
	if e.asked[key] {
		return false
	}
	e.asked[key] = true
	if e.rep.Calls >= MaxCalls {
		e.gap(key, "call limit reached")
		return false
	}
	e.rep.Calls++
	return true
}

func (e *enricher) gap(what, reason string) {
	e.rep.Gaps = append(e.rep.Gaps, Gap{What: what, Reason: reason})
}

func (e *enricher) resolved(what string) { e.rep.Resolved = append(e.rep.Resolved, what) }

func (e *enricher) add(r graph.Resource) {
	if e.have[r.Address] {
		return
	}
	e.have[r.Address] = true
	r.Change = "no-op"
	e.g.Resources = append(e.g.Resources, r)
}

// ---- managed policies ----

func (e *enricher) policies(ctx context.Context) {
	known := map[string]bool{}
	var wanted []string
	for _, r := range e.g.Resources {
		if r.Change == "delete" {
			continue
		}
		if r.Type == graph.TypeIAMPolicy && r.ARN != "" {
			known[r.ARN] = true
		}
	}
	for _, r := range e.g.Resources {
		if r.Change == "delete" {
			continue
		}
		switch r.Type {
		case graph.TypeIAMPolicyAttach:
			wanted = append(wanted, r.PolicyARN)
		case graph.TypeIAMRole:
			if r.PermissionsBoundary != "" {
				wanted = append(wanted, r.PermissionsBoundary)
			}
		}
	}
	sort.Strings(wanted)
	for _, arn := range wanted {
		if known[arn] || e.asked["policy "+arn] {
			continue
		}
		if !arnPattern.MatchString(arn) || strings.Contains(arn, "..") || strings.Contains(arn, "//") {
			e.asked["policy "+arn] = true
			e.gap("managed policy "+safe(arn), "not a policy ARN the live read can ask for")
			continue
		}
		if !e.ask("policy " + arn) {
			continue
		}
		raw, err := e.api.ManagedPolicy(ctx, arn)
		if err != nil {
			e.gap("managed policy "+arn, Reason(err))
			continue
		}
		// Scrub secret-shaped values like any other input, and check that the engine can read it.
		clean, _, err := loader.ParseSCP(raw)
		if err != nil {
			e.gap("managed policy "+arn, "the document is not a readable policy")
			continue
		}
		if _, err := policy.Parse(clean, arn); err != nil {
			e.gap("managed policy "+arn, "the document is not a readable policy")
			continue
		}
		e.add(graph.Resource{Address: "live:" + arn, Type: graph.TypeIAMPolicy, Name: arn[strings.LastIndex(arn, "/")+1:], ARN: arn, Policy: clean})
		known[arn] = true
		e.resolved("managed policy " + arn)
	}
}

// ---- route tables ----

func (e *enricher) subnetRouteTables(ctx context.Context) {
	n := len(e.g.Resources) // nodes added while reading are not walked here
	for i := 0; i < n; i++ {
		s := e.g.Resources[i]
		if s.Type != graph.TypeSubnet || s.Change == "delete" || s.RouteTable != "" {
			continue
		}
		e.routeTableOf(ctx, i)
	}
}

// routeTableOf reads the route table the subnet at index i uses and sets the subnet's route_table.
// It works by index because adding nodes can move the slice.
func (e *enricher) routeTableOf(ctx context.Context, i int) {
	s := e.g.Resources[i]
	vpc := s.VPCID
	if !idPattern.MatchString(vpc) || !strings.HasPrefix(vpc, "vpc-") {
		e.gap("route table of subnet "+s.Address, "the subnet's VPC is not a VPC id the live read can ask for")
		return
	}
	// A subnet the plan creates has no explicit association unless the plan states one: ask for the
	// VPC's main route table only. An existing subnet may have one.
	subnetID := ""
	if s.Change != "create" && idPattern.MatchString(s.ID) && strings.HasPrefix(s.ID, "subnet-") {
		subnetID = s.ID
	}
	key := "route table " + vpc + "/" + subnetID
	if !e.ask(key) {
		return
	}
	rt, err := e.api.RouteTableFor(ctx, subnetID, vpc)
	if err != nil {
		e.gap("route table of subnet "+s.Address, Reason(err))
		return
	}
	if !idPattern.MatchString(rt.ID) {
		e.gap("route table of subnet "+s.Address, "the route table id is not one the live read can use")
		return
	}
	e.addRouteTable(rt)
	e.g.Resources[i].RouteTable = rt.ID
	e.resolved("route table " + rt.ID + " of subnet " + s.Address)
}

func (e *enricher) addRouteTable(rt RouteTable) {
	if e.have["live:"+rt.ID] {
		return
	}
	e.add(graph.Resource{Address: "live:" + rt.ID, Type: graph.TypeRouteTable, ID: rt.ID, VPCID: rt.VPCID})
	for i, r := range rt.Routes {
		e.add(graph.Resource{
			Address: fmt.Sprintf("live:%s/route/%d", rt.ID, i), Type: graph.TypeRoute, RouteTable: rt.ID,
			Destination: r.Destination, TargetKind: r.TargetKind, Target: r.Target,
		})
	}
}

// ---- what the routes point at ----

// routeTargets reads the gateways the graph's routes name that the graph does not contain. It reports
// whether it added anything, so the caller can follow the chain (a NAT gateway's subnet, and its routes).
func (e *enricher) routeTargets(ctx context.Context) bool {
	have := map[string]bool{}
	subnets := map[string]bool{}
	for _, r := range e.g.Resources {
		if r.Change == "delete" {
			continue
		}
		switch r.Type {
		case graph.TypeInternetGateway, graph.TypeNATGateway, graph.TypeVPCGatewayEndpoint, graph.TypeVPCInterfaceEndpoint:
			have[r.ID] = true
		case graph.TypeSubnet:
			subnets[r.ID] = true
		}
	}
	before := len(e.g.Resources)
	routes := append([]graph.Resource{}, e.g.Resources...)
	for _, r := range routes {
		if r.Type != graph.TypeRoute || r.Change == "delete" || have[r.Target] || !idPattern.MatchString(r.Target) {
			continue
		}
		switch {
		case r.TargetKind == graph.TargetInternetGateway && strings.HasPrefix(r.Target, "igw-"):
			e.internetGateway(ctx, r.Target)
		case r.TargetKind == graph.TargetNATGateway && strings.HasPrefix(r.Target, "nat-"):
			e.natGateway(ctx, r.Target, subnets)
		case r.TargetKind == graph.TargetGatewayEndpoint && strings.HasPrefix(r.Target, "vpce-"):
			e.vpcEndpoint(ctx, r.Target)
		}
	}
	return len(e.g.Resources) > before
}

func (e *enricher) internetGateway(ctx context.Context, id string) {
	if !e.ask("igw " + id) {
		return
	}
	igw, err := e.api.InternetGateway(ctx, id)
	if err != nil {
		e.gap("internet gateway "+id, Reason(err))
		return
	}
	e.add(graph.Resource{Address: "live:" + id, Type: graph.TypeInternetGateway, ID: id, VPCID: igw.VPCID})
	e.resolved("internet gateway " + id)
}

func (e *enricher) natGateway(ctx context.Context, id string, subnets map[string]bool) {
	if !e.ask("nat " + id) {
		return
	}
	nat, err := e.api.NATGateway(ctx, id)
	if err != nil {
		e.gap("NAT gateway "+id, Reason(err))
		return
	}
	e.add(graph.Resource{Address: "live:" + id, Type: graph.TypeNATGateway, ID: id, Subnet: nat.SubnetID})
	e.resolved("NAT gateway " + id)
	if subnets[nat.SubnetID] || !idPattern.MatchString(nat.SubnetID) || !e.ask("subnet "+nat.SubnetID) {
		return
	}
	info, err := e.api.Subnet(ctx, nat.SubnetID)
	if err != nil {
		e.gap("subnet "+nat.SubnetID, Reason(err))
		return
	}
	sub := graph.Resource{Address: "live:" + info.ID, Type: graph.TypeSubnet, ID: info.ID, VPCID: info.VPCID, CIDRBlock: info.CIDR, AvailabilityZone: info.AZ}
	e.add(sub)
	e.resolved("subnet " + info.ID)
	for i := range e.g.Resources {
		if e.g.Resources[i].Address == sub.Address {
			e.routeTableOf(ctx, i)
			break
		}
	}
}

func (e *enricher) vpcEndpoint(ctx context.Context, id string) {
	if !e.ask("vpce " + id) {
		return
	}
	ep, err := e.api.VPCEndpoint(ctx, id)
	if err != nil {
		e.gap("VPC endpoint "+id, Reason(err))
		return
	}
	if ep.Type != "Gateway" {
		e.gap("VPC endpoint "+id, "only gateway endpoints are read")
		return
	}
	n := graph.Resource{Address: "live:" + id, Type: graph.TypeVPCGatewayEndpoint, ID: id, VPCID: ep.VPCID, Service: ep.Service, RouteTables: ep.RouteTables}
	if len(ep.Policy) > 0 {
		clean, _, err := loader.ParseSCP(ep.Policy)
		if err != nil {
			e.gap("VPC endpoint "+id, "the endpoint policy is not a readable policy")
			return
		}
		n.Policy = clean
	}
	e.add(n)
	e.resolved("VPC endpoint " + id)
}

// safe shortens a string for a message and keeps it to one line of printable text.
func safe(s string) string {
	if len(s) > 80 {
		s = s[:80] + "..."
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, s)
}

// Summary lists what was resolved and what could not be, one line each, for stderr. It names gaps
// and reasons only; it never prints a policy document or a service error message.
func (r *Report) Summary() []string {
	var out []string
	for _, s := range r.Resolved {
		out = append(out, "live: resolved "+s)
	}
	for _, g := range r.Gaps {
		out = append(out, "live: could not resolve "+g.What+": "+g.Reason)
	}
	if len(r.Resolved) == 0 && len(r.Gaps) == 0 {
		out = append(out, "live: nothing in the plan needed a live read")
	}
	return out
}
