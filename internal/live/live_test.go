package live

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/gutehall/Sightline/internal/graph"
	"github.com/gutehall/Sightline/internal/identity"
	"github.com/gutehall/Sightline/internal/path"
	"github.com/gutehall/Sightline/internal/verdict"
)

// fake is an API with canned answers. It records every call, so a test can say exactly what was asked.
type fake struct {
	calls    []string
	policies map[string]string
	tables   map[string]RouteTable // key "subnet/vpc"
	subnets  map[string]SubnetInfo
	igws     map[string]IGWInfo
	nats     map[string]NATInfo
	eps      map[string]EndpointInfo
	err      error // returned by every call when set
}

func (f *fake) rec(format string, a ...any) error {
	f.calls = append(f.calls, fmt.Sprintf(format, a...))
	return f.err
}

func (f *fake) ManagedPolicy(_ context.Context, arn string) (graph.RawPolicy, error) {
	if err := f.rec("ManagedPolicy %s", arn); err != nil {
		return nil, err
	}
	p, ok := f.policies[arn]
	if !ok {
		return nil, ErrNotFound
	}
	return graph.RawPolicy(p), nil
}

func (f *fake) RouteTableFor(_ context.Context, subnetID, vpcID string) (RouteTable, error) {
	if err := f.rec("RouteTableFor %s %s", subnetID, vpcID); err != nil {
		return RouteTable{}, err
	}
	rt, ok := f.tables[subnetID+"/"+vpcID]
	if !ok {
		return RouteTable{}, ErrNotFound
	}
	return rt, nil
}

func (f *fake) Subnet(_ context.Context, id string) (SubnetInfo, error) {
	if err := f.rec("Subnet %s", id); err != nil {
		return SubnetInfo{}, err
	}
	s, ok := f.subnets[id]
	if !ok {
		return SubnetInfo{}, ErrNotFound
	}
	return s, nil
}

func (f *fake) InternetGateway(_ context.Context, id string) (IGWInfo, error) {
	if err := f.rec("InternetGateway %s", id); err != nil {
		return IGWInfo{}, err
	}
	g, ok := f.igws[id]
	if !ok {
		return IGWInfo{}, ErrNotFound
	}
	return g, nil
}

func (f *fake) NATGateway(_ context.Context, id string) (NATInfo, error) {
	if err := f.rec("NATGateway %s", id); err != nil {
		return NATInfo{}, err
	}
	n, ok := f.nats[id]
	if !ok {
		return NATInfo{}, ErrNotFound
	}
	return n, nil
}

func (f *fake) VPCEndpoint(_ context.Context, id string) (EndpointInfo, error) {
	if err := f.rec("VPCEndpoint %s", id); err != nil {
		return EndpointInfo{}, err
	}
	e, ok := f.eps[id]
	if !ok {
		return EndpointInfo{}, ErrNotFound
	}
	return e, nil
}

const (
	vpc      = "vpc-0123456789abcdef0"
	rtbMain  = "rtb-0123456789abcdef0"
	rtbNAT   = "rtb-0fedcba987654321"
	igw      = "igw-0123456789abcdef0"
	nat      = "nat-0123456789abcdef0"
	vpce     = "vpce-0123456789abcdef0"
	subApp   = "subnet-0123456789abcdef0"
	subPub   = "subnet-0fedcba987654321"
	roleARN  = "arn:aws:iam::111111111111:role/app"
	s3Policy = "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess"
)

func doc(statements string) string {
	return `{"Version":"2012-10-17","Statement":[` + statements + `]}`
}

func hasEvidence(f verdict.Finding, sub string) bool {
	for _, e := range f.Evidence {
		if strings.Contains(e, sub) {
			return true
		}
	}
	return false
}

// ---- managed policies ----

func policyGraph(attachARN string) *graph.Graph {
	return &graph.Graph{Version: 1, Resources: []graph.Resource{
		{Address: "aws_s3_bucket.b", Type: graph.TypeS3Bucket, Name: "b", ARN: "arn:aws:s3:::b"},
		{Address: "aws_iam_role.r", Type: graph.TypeIAMRole, Name: "r", ARN: roleARN},
		{Address: "aws_iam_role_policy_attachment.a", Type: graph.TypeIAMPolicyAttach, Role: "r", PolicyARN: attachARN},
	}}
}

func getObject(t *testing.T, g *graph.Graph) verdict.Finding {
	t.Helper()
	fs, err := identity.Evaluate(g, identity.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fs {
		if f.Subject == roleARN && f.Action == "s3:GetObject" {
			return f
		}
	}
	t.Fatal("no finding")
	return verdict.Finding{}
}

func TestAManagedPolicyNotInThePlanIsReadAndClosesTheUnknown(t *testing.T) {
	g := policyGraph(s3Policy)
	if f := getObject(t, g); f.Result != verdict.Unknown {
		t.Fatalf("without a live read: %+v", f)
	}
	api := &fake{policies: map[string]string{s3Policy: doc(`{"Sid":"Read","Effect":"Allow","Action":"s3:GetObject","Resource":"*"}`)}}
	rep := Enrich(context.Background(), g, api)
	f := getObject(t, g)
	if f.Result != verdict.Allow || f.Evidence[0] != "identity:Read" {
		t.Fatalf("%+v", f)
	}
	if !reflect.DeepEqual(rep.Resolved, []string{"managed policy " + s3Policy}) || len(rep.Gaps) != 0 {
		t.Fatalf("%+v", rep)
	}
	if !reflect.DeepEqual(api.calls, []string{"ManagedPolicy " + s3Policy}) {
		t.Fatalf("calls = %v", api.calls)
	}
}

func TestADeniedOrMissingCredentialLeavesTheHopUnknownAndNamesTheGap(t *testing.T) {
	for err, reason := range map[error]string{
		ErrDenied: "access denied", ErrNoCredentials: "no credentials", ErrNotFound: "not found",
		errors.New("RequestError: send request failed: dial tcp: lookup iam.amazonaws.com: AKIAIOSFODNN7EXAMPLE"): "request failed",
		context.DeadlineExceeded: "timed out",
	} {
		g := policyGraph(s3Policy)
		rep := Enrich(context.Background(), g, &fake{err: err})
		if f := getObject(t, g); f.Result != verdict.Unknown {
			t.Fatalf("%v: %+v", err, f)
		}
		if len(rep.Gaps) != 1 || rep.Gaps[0].What != "managed policy "+s3Policy || rep.Gaps[0].Reason != reason {
			t.Fatalf("%v: gaps = %+v", err, rep.Gaps)
		}
		out := strings.Join(rep.Summary(), "\n")
		if strings.Contains(out, "AKIA") || strings.Contains(out, "dial tcp") {
			t.Fatalf("the summary echoes the service's message:\n%s", out)
		}
		if !strings.Contains(out, "live: could not resolve managed policy "+s3Policy+": "+reason) {
			t.Fatalf("%s", out)
		}
	}
}

func TestAPolicyDocumentIsScrubbedAndMustBeReadable(t *testing.T) {
	key := "AKIA" + "IOSFODNN7EXAMPLE"
	g := policyGraph(s3Policy)
	Enrich(context.Background(), g, &fake{policies: map[string]string{s3Policy: doc(`{"Sid":"` + key + `","Effect":"Allow","Action":"s3:GetObject","Resource":"*"}`)}})
	b, _ := json.Marshal(g)
	if strings.Contains(string(b), "AKIA") {
		t.Fatalf("a secret-shaped value from the account reached the graph: %s", b)
	}
	for name, body := range map[string]string{"not json": "nope", "no statement": `{"Version":"2012-10-17"}`, "bad effect": doc(`{"Effect":"Maybe","Action":"*"}`)} {
		g := policyGraph(s3Policy)
		rep := Enrich(context.Background(), g, &fake{policies: map[string]string{s3Policy: body}})
		if len(rep.Gaps) != 1 || rep.Gaps[0].Reason != "the document is not a readable policy" || getObject(t, g).Result != verdict.Unknown {
			t.Errorf("%s: %+v", name, rep)
		}
	}
}

func TestOnlyWellFormedIdsAreEverSent(t *testing.T) {
	g := &graph.Graph{Version: 1, Resources: []graph.Resource{
		{Address: "r", Type: graph.TypeIAMRole, Name: "r", ARN: roleARN, PermissionsBoundary: "arn:aws:iam::${AWS::AccountId}:policy/p"},
		{Address: "a1", Type: graph.TypeIAMPolicyAttach, Role: "r", PolicyARN: "not an arn"},
		{Address: "a2", Type: graph.TypeIAMPolicyAttach, Role: "r", PolicyARN: "arn:aws:iam::aws:policy/../../escape"},
		{Address: "a3", Type: graph.TypeIAMPolicyAttach, Role: "r", PolicyARN: "arn:aws:iam::aws:policy/x\nInjected: header"},
		{Address: "s1", Type: graph.TypeSubnet, ID: "subnet-1", VPCID: "${aws_vpc.main.id}", Change: "create"},
		{Address: "s2", Type: graph.TypeSubnet, ID: "subnet-0123456789abcdef0", VPCID: "vpc-notahexid", Change: "create"},
		{Address: "s3", Type: graph.TypeSubnet, ID: "x", VPCID: "", Change: "create"},
		{Address: "rt", Type: graph.TypeRoute, RouteTable: "rtb-1", Destination: "0.0.0.0/0", TargetKind: graph.TargetInternetGateway, Target: "igw-not-hex"},
		{Address: "rt2", Type: graph.TypeRoute, RouteTable: "rtb-1", Destination: "0.0.0.0/0", TargetKind: graph.TargetNATGateway, Target: "${aws_nat_gateway.n.id}"},
	}}
	api := &fake{}
	rep := Enrich(context.Background(), g, api)
	if len(api.calls) != 0 {
		t.Fatalf("something not a well-formed id was sent: %v", api.calls)
	}
	if rep.Calls != 0 {
		t.Fatalf("calls = %d", rep.Calls)
	}
	if len(rep.Gaps) == 0 {
		t.Fatal("the unresolvable hops should be named")
	}
	for _, g := range rep.Gaps {
		if strings.ContainsAny(g.What, "\n\r") {
			t.Fatalf("a gap carries a control character: %q", g.What)
		}
	}
}

func TestEachThingIsAskedOnceAndTheTotalIsBounded(t *testing.T) {
	g := policyGraph(s3Policy)
	g.Resources = append(g.Resources,
		graph.Resource{Address: "a2", Type: graph.TypeIAMPolicyAttach, Role: "r", PolicyARN: s3Policy},
		graph.Resource{Address: "a3", Type: graph.TypeIAMPolicyAttach, Role: "r", PolicyARN: s3Policy})
	api := &fake{}
	Enrich(context.Background(), g, api)
	if len(api.calls) != 1 {
		t.Fatalf("calls = %v", api.calls)
	}
	// Past the limit the live read stops asking and says so.
	big := &graph.Graph{Version: 1}
	for i := 0; i < MaxCalls+20; i++ {
		big.Resources = append(big.Resources, graph.Resource{Address: fmt.Sprintf("a%d", i), Type: graph.TypeIAMPolicyAttach, Role: "r", PolicyARN: fmt.Sprintf("arn:aws:iam::aws:policy/P%d", i)})
	}
	api = &fake{}
	rep := Enrich(context.Background(), big, api)
	if len(api.calls) != MaxCalls || rep.Calls != MaxCalls {
		t.Fatalf("calls = %d", len(api.calls))
	}
	found := false
	for _, g := range rep.Gaps {
		found = found || g.Reason == "call limit reached"
	}
	if !found {
		t.Fatal("the call limit was not reported")
	}
}

// ---- routes ----

func routeWorld(change, subnetID string) *graph.Graph {
	return &graph.Graph{Version: 1, Source: graph.Source{Kind: "terraform"}, Resources: []graph.Resource{
		{Address: "aws_subnet.app", Type: graph.TypeSubnet, ID: subnetID, VPCID: vpc, CIDRBlock: "10.0.1.0/24", Change: change},
	}}
}

func reach(t *testing.T, g *graph.Graph) verdict.Finding {
	t.Helper()
	fs := path.EvaluateS3Reach(g)
	if len(fs) == 0 {
		t.Fatal("no path finding")
	}
	return fs[0]
}

func TestTheMainRouteTableIsReadAndAGatewayEndpointRouteProvesThePath(t *testing.T) {
	g := routeWorld("create", "")
	if f := reach(t, g); f.Result != verdict.Unknown {
		t.Fatalf("without a live read: %+v", f)
	}
	api := &fake{
		tables: map[string]RouteTable{"/" + vpc: {ID: rtbMain, VPCID: vpc, Routes: []Route{{Destination: "pl-6ea54007", TargetKind: graph.TargetGatewayEndpoint, Target: vpce}}}},
		eps:    map[string]EndpointInfo{vpce: {ID: vpce, VPCID: vpc, Type: "Gateway", Service: "com.amazonaws.eu-north-1.s3", RouteTables: []string{rtbMain}}},
	}
	rep := Enrich(context.Background(), g, api)
	f := reach(t, g)
	if f.Result != verdict.Reachable || !hasEvidence(f, "route-table:live:"+rtbMain) || !hasEvidence(f, "gateway-endpoint:live:"+vpce) {
		t.Fatalf("%+v", f)
	}
	// A subnet the plan creates asks for the main route table only.
	if !reflect.DeepEqual(api.calls, []string{"RouteTableFor  " + vpc, "VPCEndpoint " + vpce}) {
		t.Fatalf("calls = %v", api.calls)
	}
	if len(rep.Gaps) != 0 {
		t.Fatalf("%+v", rep.Gaps)
	}
}

func TestAnExistingSubnetAsksForItsOwnAssociation(t *testing.T) {
	g := routeWorld("no-op", subApp)
	api := &fake{tables: map[string]RouteTable{subApp + "/" + vpc: {ID: rtbMain, VPCID: vpc}}}
	Enrich(context.Background(), g, api)
	if !reflect.DeepEqual(api.calls, []string{"RouteTableFor " + subApp + " " + vpc}) {
		t.Fatalf("calls = %v", api.calls)
	}
}

func TestANATChainIsFollowedToAnInternetGateway(t *testing.T) {
	g := routeWorld("create", "")
	api := &fake{
		tables: map[string]RouteTable{
			"/" + vpc:          {ID: rtbMain, VPCID: vpc, Routes: []Route{{Destination: "0.0.0.0/0", TargetKind: graph.TargetNATGateway, Target: nat}}},
			subPub + "/" + vpc: {ID: rtbNAT, VPCID: vpc, Routes: []Route{{Destination: "0.0.0.0/0", TargetKind: graph.TargetInternetGateway, Target: igw}}},
		},
		nats:    map[string]NATInfo{nat: {ID: nat, SubnetID: subPub}},
		subnets: map[string]SubnetInfo{subPub: {ID: subPub, VPCID: vpc, CIDR: "10.0.0.0/24", AZ: "eu-north-1a"}},
		igws:    map[string]IGWInfo{igw: {ID: igw, VPCID: vpc}},
	}
	rep := Enrich(context.Background(), g, api)
	f := reach(t, g)
	if f.Result != verdict.Reachable || !hasEvidence(f, "nat-gateway:live:"+nat) || !hasEvidence(f, "internet-gateway:live:"+igw) {
		t.Fatalf("%+v\ngaps %+v", f, rep.Gaps)
	}
}

func TestADeniedCallAtAnyStepNeverMakesThePathReachable(t *testing.T) {
	full := func() *fake {
		return &fake{
			tables: map[string]RouteTable{
				"/" + vpc:          {ID: rtbMain, VPCID: vpc, Routes: []Route{{Destination: "0.0.0.0/0", TargetKind: graph.TargetNATGateway, Target: nat}}},
				subPub + "/" + vpc: {ID: rtbNAT, VPCID: vpc, Routes: []Route{{Destination: "0.0.0.0/0", TargetKind: graph.TargetInternetGateway, Target: igw}}},
			},
			nats:    map[string]NATInfo{nat: {ID: nat, SubnetID: subPub}},
			subnets: map[string]SubnetInfo{subPub: {ID: subPub, VPCID: vpc, CIDR: "10.0.0.0/24"}},
			igws:    map[string]IGWInfo{igw: {ID: igw, VPCID: vpc}},
		}
	}
	// Control: everything answered.
	if f := reach(t, func() *graph.Graph { g := routeWorld("create", ""); Enrich(context.Background(), g, full()); return g }()); f.Result != verdict.Reachable {
		t.Fatalf("control: %+v", f)
	}
	for _, drop := range []string{"main route table", "nat", "subnet", "igw", "nat subnet route table"} {
		api := full()
		switch drop {
		case "main route table":
			delete(api.tables, "/"+vpc)
		case "nat":
			delete(api.nats, nat)
		case "subnet":
			delete(api.subnets, subPub)
		case "igw":
			delete(api.igws, igw)
		case "nat subnet route table":
			delete(api.tables, subPub+"/"+vpc)
		}
		g := routeWorld("create", "")
		rep := Enrich(context.Background(), g, api)
		f := reach(t, g)
		if f.Result == verdict.Reachable {
			t.Errorf("without the %s the path was reachable: %+v", drop, f)
		}
		if len(rep.Gaps) == 0 {
			t.Errorf("without the %s no gap was named", drop)
		}
	}
	for _, err := range []error{ErrDenied, ErrNoCredentials} {
		g := routeWorld("create", "")
		rep := Enrich(context.Background(), g, &fake{err: err})
		if f := reach(t, g); f.Result != verdict.Unknown {
			t.Errorf("%v: %+v", err, f)
		}
		if len(rep.Gaps) != 1 || rep.Gaps[0].What != "route table of subnet aws_subnet.app" {
			t.Errorf("%v: %+v", err, rep.Gaps)
		}
	}
}

func TestInterfaceEndpointsAreNotReadAndSaySo(t *testing.T) {
	g := routeWorld("create", "")
	api := &fake{
		tables: map[string]RouteTable{"/" + vpc: {ID: rtbMain, VPCID: vpc, Routes: []Route{{Destination: "0.0.0.0/0", TargetKind: graph.TargetGatewayEndpoint, Target: vpce}}}},
		eps:    map[string]EndpointInfo{vpce: {ID: vpce, VPCID: vpc, Type: "Interface"}},
	}
	rep := Enrich(context.Background(), g, api)
	if f := reach(t, g); f.Result == verdict.Reachable {
		t.Fatalf("%+v", f)
	}
	if len(rep.Gaps) != 1 || rep.Gaps[0].Reason != "only gateway endpoints are read" {
		t.Fatalf("%+v", rep.Gaps)
	}
}

func TestTheLiveReadAddsAndNeverChangesWhatThePlanStates(t *testing.T) {
	g := routeWorld("create", "")
	g.Resources = append(g.Resources,
		graph.Resource{Address: "aws_subnet.stated", Type: graph.TypeSubnet, ID: subApp, VPCID: vpc, RouteTable: "rtb-stated", Change: "create"},
		graph.Resource{Address: "aws_route.stated", Type: graph.TypeRoute, RouteTable: "rtb-stated", Destination: "0.0.0.0/0", TargetKind: graph.TargetLocal, Target: "local"})
	before := append([]graph.Resource{}, g.Resources...)
	api := &fake{tables: map[string]RouteTable{"/" + vpc: {ID: rtbMain, VPCID: vpc}}}
	Enrich(context.Background(), g, api)
	// The stated subnet was not asked about, and the plan's own nodes are untouched except that the
	// subnet with no route table was given the main one.
	if len(api.calls) != 1 {
		t.Fatalf("calls = %v", api.calls)
	}
	for i, r := range before {
		got := g.Resources[i]
		if r.Address == "aws_subnet.app" {
			r.RouteTable = rtbMain
		}
		if !reflect.DeepEqual(got, r) {
			t.Fatalf("node %s changed:\n got %+v\nwant %+v", r.Address, got, r)
		}
	}
	for _, r := range g.Resources[len(before):] {
		if !strings.HasPrefix(r.Address, "live:") {
			t.Fatalf("an added node is not marked live: %s", r.Address)
		}
	}
}

// ---- read-only ----

func TestTheAPIHasOnlyReadMethods(t *testing.T) {
	want := []string{"InternetGateway", "ManagedPolicy", "NATGateway", "RouteTableFor", "Subnet", "VPCEndpoint"}
	typ := reflect.TypeOf((*API)(nil)).Elem()
	var got []string
	for i := 0; i < typ.NumMethod(); i++ {
		got = append(got, typ.Method(i).Name)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("the API's methods changed: %v, want %v. A new method must be a read, and this list updated on purpose", got, want)
	}
	for _, m := range got {
		for _, banned := range []string{"Create", "Delete", "Put", "Update", "Modify", "Attach", "Detach", "Associate", "Disassociate", "Replace", "Authorize", "Revoke", "Terminate", "Run", "Start", "Stop", "Tag", "Untag", "Set", "Add", "Remove", "Enable", "Disable"} {
			if strings.HasPrefix(m, banned) {
				t.Errorf("method %s looks like a write", m)
			}
		}
	}
}

func TestSummaryNamesOnlyGapsAndReasons(t *testing.T) {
	rep := &Report{}
	if got := rep.Summary(); !reflect.DeepEqual(got, []string{"live: nothing in the plan needed a live read"}) {
		t.Fatalf("%v", got)
	}
	rep = &Report{Resolved: []string{"internet gateway " + igw}, Gaps: []Gap{{What: "NAT gateway " + nat, Reason: "access denied"}}}
	want := []string{"live: resolved internet gateway " + igw, "live: could not resolve NAT gateway " + nat + ": access denied"}
	if got := rep.Summary(); !reflect.DeepEqual(got, want) {
		t.Fatalf("%v", got)
	}
}
