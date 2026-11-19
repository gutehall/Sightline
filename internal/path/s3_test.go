package path

import (
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/gutehall/Sightline/internal/graph"
	"github.com/gutehall/Sightline/internal/loader"
	"github.com/gutehall/Sightline/internal/verdict"
)

var update = flag.Bool("update", false, "rewrite golden verdicts")

const (
	fixtures = "../../test/fixtures"
	golden   = "../../test/golden"
)

func tf(t *testing.T, name string) *graph.Graph {
	t.Helper()
	g, _, err := loader.LoadTerraformPlan(filepath.Join(fixtures, name, "plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func one(t *testing.T, g *graph.Graph, subject string) verdict.Finding {
	t.Helper()
	for _, f := range EvaluateS3Reach(g) {
		if f.Subject == subject {
			return f
		}
	}
	t.Fatalf("no finding for %s", subject)
	return verdict.Finding{}
}

func TestPassingFixtureIsReachableThroughTheGatewayEndpoint(t *testing.T) {
	f := one(t, tf(t, "passing"), "aws_subnet.private")
	want := []string{"subnet:aws_subnet.private", "route-table:aws_route_table.private", "route:aws_route.s3", "gateway-endpoint:aws_vpc_endpoint.s3"}
	if f.Result != verdict.Reachable || !reflect.DeepEqual(f.Evidence, want) {
		t.Fatalf("%+v", f)
	}
	if f.Kind != verdict.KindPath || f.Action != Action || f.Resource != Resource {
		t.Fatalf("%+v", f)
	}
}

func TestFixtureWithNoRouteIsUnreachableAndNamesTheMissingHop(t *testing.T) {
	f := one(t, tf(t, "noroute"), "aws_subnet.private")
	if f.Result != verdict.Unreachable {
		t.Fatalf("%+v", f)
	}
	last := f.Evidence[len(f.Evidence)-1]
	if want := "missing:route to S3 (no gateway endpoint route for S3 and no default route)"; last != want {
		t.Fatalf("last evidence = %q", last)
	}
}

func TestNATThenInternetGatewayIsReachable(t *testing.T) {
	g := tf(t, "nat")
	f := one(t, g, "aws_subnet.private")
	want := []string{
		"subnet:aws_subnet.private", "route-table:aws_route_table.private", "route:aws_route.private_default",
		"nat-gateway:aws_nat_gateway.main", "subnet:aws_subnet.public", "route-table:aws_route_table.public",
		"route:aws_route.public_default", "internet-gateway:aws_internet_gateway.main",
	}
	if f.Result != verdict.Reachable || !reflect.DeepEqual(f.Evidence, want) {
		t.Fatalf("%+v", f)
	}
	// The public subnet itself goes straight to the internet gateway: the workload's public IP is not modeled.
	if p := one(t, g, "aws_subnet.public"); p.Result != verdict.Unknown {
		t.Fatalf("%+v", p)
	}
}

func TestFailingFixtureRouteToInternetIsNotProvedReachable(t *testing.T) {
	f := one(t, tf(t, "failing"), "aws_subnet.private")
	if f.Result != verdict.Unknown {
		t.Fatalf("%+v", f)
	}
}

func TestChangeSetAndCDKAreReachableToo(t *testing.T) {
	opts := loader.CFNOptions{AccountID: "111111111111", Region: "eu-north-1"}
	cfn, _, err := loader.LoadCloudFormationChangeSet(
		filepath.Join(fixtures, "cloudformation/passing/changeset.json"),
		filepath.Join(fixtures, "cloudformation/passing/template.json"), opts)
	if err != nil {
		t.Fatal(err)
	}
	cdk, _, err := loader.LoadCDKSynth(filepath.Join(fixtures, "cdk/passing"), loader.CFNOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for name, g := range map[string]*graph.Graph{"change set": cfn, "cdk": cdk} {
		fs := EvaluateS3Reach(g)
		if len(fs) != 1 || fs[0].Result != verdict.Reachable {
			t.Fatalf("%s: %+v", name, fs)
		}
	}
}

// --- synthetic graphs ---

func net(rs ...graph.Resource) *graph.Graph {
	return &graph.Graph{Version: 1, Source: graph.Source{Kind: "terraform"}, Resources: rs}
}

func subnet(addr, id, rt string) graph.Resource {
	return graph.Resource{Address: addr, Type: graph.TypeSubnet, ID: id, RouteTable: rt}
}

func table(addr, id string) graph.Resource {
	return graph.Resource{Address: addr, Type: graph.TypeRouteTable, ID: id}
}

func route(addr, rt, dest, kind, target string) graph.Resource {
	return graph.Resource{Address: addr, Type: graph.TypeRoute, RouteTable: rt, Destination: dest, TargetKind: kind, Target: target}
}

func endpoint(addr, id, service string, policy string) graph.Resource {
	e := graph.Resource{Address: addr, Type: graph.TypeVPCGatewayEndpoint, ID: id, Service: service}
	if policy != "" {
		e.Policy = json.RawMessage(policy)
	}
	return e
}

func TestSubnetWithoutARouteTableIsUnknown(t *testing.T) {
	f := one(t, net(subnet("s", "s-1", "")), "s")
	if f.Result != verdict.Unknown {
		t.Fatalf("%+v", f)
	}
}

func TestRouteTableNotInThePlanIsUnknown(t *testing.T) {
	f := one(t, net(subnet("s", "s-1", "rtb-x")), "s")
	if f.Result != verdict.Unknown {
		t.Fatalf("%+v", f)
	}
}

func TestEndpointForAnotherServiceDoesNotReachS3(t *testing.T) {
	g := net(subnet("s", "s-1", "rt"), table("rt", "rt"),
		endpoint("ep", "vpce-d", "com.amazonaws.eu-north-1.dynamodb", ""),
		route("r", "rt", "prefix-list:dynamodb", graph.TargetGatewayEndpoint, "vpce-d"))
	if f := one(t, g, "s"); f.Result != verdict.Unreachable {
		t.Fatalf("%+v", f)
	}
}

func TestRouteToAnEndpointNotInThePlanIsUnknown(t *testing.T) {
	g := net(subnet("s", "s-1", "rt"), table("rt", "rt"), route("r", "rt", "pl", graph.TargetGatewayEndpoint, "vpce-missing"))
	if f := one(t, g, "s"); f.Result != verdict.Unknown {
		t.Fatalf("%+v", f)
	}
}

func TestEndpointPolicies(t *testing.T) {
	full := `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"*","Resource":"*"}]}`
	s3full := `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:*","Resource":"*"}]}`
	getOnly := `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"*"}]}`
	deny := `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"*","Resource":"*"},{"Effect":"Deny","Principal":"*","Action":"s3:*","Resource":"arn:aws:s3:::b/*"}]}`
	cond := `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"*","Resource":"*","Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-1"}}}]}`
	for name, c := range map[string]struct{ policy, want string }{
		"none":        {"", verdict.Reachable},
		"full":        {full, verdict.Reachable},
		"s3 full":     {s3full, verdict.Reachable},
		"get only":    {getOnly, verdict.Unknown},
		"has a deny":  {deny, verdict.Unknown},
		"conditional": {cond, verdict.Unknown},
		"unreadable":  {`{"Statement":[{"Effect":"Bad","Action":"*"}]}`, verdict.Unknown},

		"deny covers every action":          {`{"Statement":[{"Effect":"Allow","Principal":"*","Action":"*","Resource":"*"},{"Effect":"Deny","Principal":"*","Action":"s3:*","Resource":"*"}]}`, verdict.Unreachable},
		"deny with a proved condition":      {`{"Statement":[{"Effect":"Allow","Principal":"*","Action":"*","Resource":"*"},{"Effect":"Deny","Principal":"*","Action":"s3:*","Resource":"*","Condition":{"StringEquals":{"aws:SourceVpce":"vpce-s3"}}}]}`, verdict.Unreachable},
		"deny whose condition is false":     {`{"Statement":[{"Effect":"Allow","Principal":"*","Action":"*","Resource":"*"},{"Effect":"Deny","Principal":"*","Action":"s3:*","Resource":"*","Condition":{"StringNotEquals":{"aws:SourceVpce":"vpce-s3"}}}]}`, verdict.Reachable},
		"deny with an undecided condition":  {`{"Statement":[{"Effect":"Allow","Principal":"*","Action":"*","Resource":"*"},{"Effect":"Deny","Principal":"*","Action":"s3:*","Resource":"*","Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-1"}}}]}`, verdict.Unknown},
		"allow with a proved condition":     {`{"Statement":[{"Effect":"Allow","Principal":"*","Action":"*","Resource":"*","Condition":{"StringEquals":{"aws:SourceVpce":"vpce-s3","aws:RequestedRegion":"eu-north-1"}}}]}`, verdict.Reachable},
		"allow with a false condition":      {`{"Statement":[{"Effect":"Allow","Principal":"*","Action":"*","Resource":"*","Condition":{"StringEquals":{"aws:SourceVpce":"vpce-other"}}}]}`, verdict.Unknown},
		"allow to a named principal":        {`{"Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::1:role/r"},"Action":"*","Resource":"*"}]}`, verdict.Unknown},
		"allow that covers only one bucket": {`{"Statement":[{"Effect":"Allow","Principal":"*","Action":"*","Resource":"arn:aws:s3:::b/*"}]}`, verdict.Unknown},
	} {
		g := net(subnet("s", "s-1", "rt"), table("rt", "rt"),
			endpoint("ep", "vpce-s3", "com.amazonaws.eu-north-1.s3", c.policy),
			route("r", "rt", "pl", graph.TargetGatewayEndpoint, "vpce-s3"))
		if f := one(t, g, "s"); f.Result != c.want {
			t.Errorf("%s: %+v, want %s", name, f, c.want)
		}
	}
}

func TestEndpointRouteBeatsDefaultRoute(t *testing.T) {
	g := net(subnet("s", "s-1", "rt"), table("rt", "rt"),
		route("def", "rt", "0.0.0.0/0", graph.TargetOther, "tgw-1"),
		endpoint("ep", "vpce-s3", "com.amazonaws.eu-north-1.s3", ""),
		route("r", "rt", "pl", graph.TargetGatewayEndpoint, "vpce-s3"))
	if f := one(t, g, "s"); f.Result != verdict.Reachable {
		t.Fatalf("%+v", f)
	}
}

func TestNATBreaks(t *testing.T) {
	base := func(pubRoutes ...graph.Resource) *graph.Graph {
		rs := []graph.Resource{
			subnet("priv", "sp", "rp"), subnet("pub", "sb", "rb"), table("rp", "rp"), table("rb", "rb"),
			{Address: "nat", Type: graph.TypeNATGateway, ID: "nat-1", Subnet: "sb"},
			route("rd", "rp", "0.0.0.0/0", graph.TargetNATGateway, "nat-1"),
			{Address: "igw", Type: graph.TypeInternetGateway, ID: "igw-1"},
		}
		return net(append(rs, pubRoutes...)...)
	}
	t.Run("NAT subnet has no default route", func(t *testing.T) {
		f := one(t, base(), "priv")
		if f.Result != verdict.Unreachable || f.Evidence[len(f.Evidence)-1] != "missing:default route in the NAT gateway's route table" {
			t.Fatalf("%+v", f)
		}
	})
	t.Run("NAT subnet routes to something unmodeled", func(t *testing.T) {
		if f := one(t, base(route("x", "rb", "0.0.0.0/0", graph.TargetOther, "tgw-1")), "priv"); f.Result != verdict.Unknown {
			t.Fatalf("%+v", f)
		}
	})
	t.Run("internet gateway not in the plan", func(t *testing.T) {
		if f := one(t, base(route("x", "rb", "0.0.0.0/0", graph.TargetInternetGateway, "igw-other")), "priv"); f.Result != verdict.Unknown {
			t.Fatalf("%+v", f)
		}
	})
	t.Run("NAT gateway not in the plan", func(t *testing.T) {
		g := net(subnet("priv", "sp", "rp"), table("rp", "rp"), route("rd", "rp", "0.0.0.0/0", graph.TargetNATGateway, "nat-gone"))
		if f := one(t, g, "priv"); f.Result != verdict.Unknown {
			t.Fatalf("%+v", f)
		}
	})
	t.Run("NAT subnet not in the plan", func(t *testing.T) {
		g := net(subnet("priv", "sp", "rp"), table("rp", "rp"), route("rd", "rp", "0.0.0.0/0", graph.TargetNATGateway, "nat-1"),
			graph.Resource{Address: "nat", Type: graph.TypeNATGateway, ID: "nat-1", Subnet: "sb-gone"})
		if f := one(t, g, "priv"); f.Result != verdict.Unknown {
			t.Fatalf("%+v", f)
		}
	})
	t.Run("complete", func(t *testing.T) {
		if f := one(t, base(route("x", "rb", "0.0.0.0/0", graph.TargetInternetGateway, "igw-1")), "priv"); f.Result != verdict.Reachable {
			t.Fatalf("%+v", f)
		}
	})
}

func TestSecurityGroupsDoNotChangeAGatewayEndpointPath(t *testing.T) {
	g := tf(t, "passing")
	with := append([]graph.Resource{}, g.Resources...)
	with = append(with, graph.Resource{Address: "aws_security_group.deny_all", Type: graph.TypeSecurityGroup, ID: "sg-1",
		Rules: []graph.SGRule{{Direction: "egress", Protocol: "-1"}}})
	g2 := *g
	g2.Resources = with
	a, b := EvaluateS3Reach(g), EvaluateS3Reach(&g2)
	if !reflect.DeepEqual(a, b) || a[0].Result != verdict.Reachable {
		t.Fatalf("a=%+v b=%+v", a, b)
	}
}

func TestDeletedResourcesAreNotPartOfTheState(t *testing.T) {
	g := tf(t, "passing")
	for i := range g.Resources {
		if g.Resources[i].Type == graph.TypeRoute {
			g.Resources[i].Change = "delete"
		}
	}
	f := one(t, g, "aws_subnet.private")
	if f.Result != verdict.Unreachable {
		t.Fatalf("%+v", f)
	}
}

func TestOneFindingPerSubnetInStableOrder(t *testing.T) {
	g := tf(t, "nat")
	fs := EvaluateS3Reach(g)
	if len(fs) != 2 || fs[0].Subject != "aws_subnet.private" || fs[1].Subject != "aws_subnet.public" {
		t.Fatalf("%+v", fs)
	}
	if !reflect.DeepEqual(fs, EvaluateS3Reach(tf(t, "nat"))) {
		t.Fatal("two runs differ")
	}
}

func TestGoldenVerdicts(t *testing.T) {
	for _, name := range []string{"passing", "failing", "noroute", "nat", "nacl", "tgw", "firewall", "tgw-egress", "interface-endpoint", "privatelink", "v2/acl-allow", "v2/acl-deny", "v2/acl-partial"} {
		t.Run(name, func(t *testing.T) {
			v := verdict.New(EvaluateS3Reach(tf(t, name)))
			path := filepath.Join(golden, "path-"+strings.ReplaceAll(name, "/", "-")+".verdict.json")
			got, _ := json.MarshalIndent(v, "", "  ")
			got = append(got, '\n')
			if *update {
				if err := os.WriteFile(path, got, 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != string(want) {
				t.Fatalf("verdict differs from %s; rerun with -update if intended", path)
			}
		})
	}
}

// --- an unmodeled hop is unknown, never reachable ---

func hasEvidence(f verdict.Finding, sub string) bool {
	for _, e := range f.Evidence {
		if strings.Contains(e, sub) {
			return true
		}
	}
	return false
}

func TestNetworkACLMakesTheReachablePathUnknownAndNamesTheACL(t *testing.T) {
	f := one(t, tf(t, "nacl"), "aws_subnet.private")
	if f.Result != verdict.Unknown || !hasEvidence(f, "unknown:network ACL aws_network_acl.private does not state the egress direction") {
		t.Fatalf("%+v", f)
	}
	// The hops that were walked are still listed, so the reviewer sees the path that is unproved.
	if !hasEvidence(f, "gateway-endpoint:aws_vpc_endpoint.s3") {
		t.Fatalf("%+v", f)
	}
}

func TestNetworkACLDoesNotTurnAnUnreachablePathReachableOrUnknown(t *testing.T) {
	g := tf(t, "noroute")
	g.Skipped = append(g.Skipped, graph.Skipped{Address: "aws_network_acl.x", Type: "aws_network_acl"})
	if f := one(t, g, "aws_subnet.private"); f.Result != verdict.Unreachable {
		t.Fatalf("%+v", f)
	}
}

func TestEveryNetworkACLResourceTypeIsRecognized(t *testing.T) {
	for _, typ := range []string{"aws_network_acl", "aws_network_acl_rule", "aws_default_network_acl", "aws_network_acl_association",
		"AWS::EC2::NetworkAcl", "AWS::EC2::NetworkAclEntry", "AWS::EC2::SubnetNetworkAclAssociation"} {
		g := tf(t, "passing")
		g.Skipped = append(g.Skipped, graph.Skipped{Address: "acl", Type: typ})
		if f := one(t, g, "aws_subnet.private"); f.Result != verdict.Unknown {
			t.Errorf("%s: %+v", typ, f)
		}
	}
	g := tf(t, "passing")
	g.Skipped = append(g.Skipped, graph.Skipped{Address: "x", Type: "aws_lambda_function"})
	if f := one(t, g, "aws_subnet.private"); f.Result != verdict.Reachable {
		t.Errorf("an unrelated skipped type changed the result: %+v", f)
	}
}

func TestRouteToATransitGatewayIsUnknown(t *testing.T) {
	f := one(t, tf(t, "tgw"), "aws_subnet.private")
	if f.Result != verdict.Unknown || !hasEvidence(f, "Transit Gateway tgw-0abc is not in the plan") {
		t.Fatalf("%+v", f)
	}
}

func TestRouteToAFirewallOrInterfaceEndpointIsUnknown(t *testing.T) {
	f := one(t, tf(t, "firewall"), "aws_subnet.private")
	if f.Result != verdict.Unknown || !hasEvidence(f, "endpoint vpce-fw is not in the plan") || !hasEvidence(f, "interface endpoint or a firewall") {
		t.Fatalf("%+v", f)
	}
}

func TestUnmodeledNonDefaultRoutes(t *testing.T) {
	for name, c := range map[string]struct {
		dest string
		want string
	}{
		"public destination":  {"203.0.113.0/24", verdict.Unknown},
		"prefix list":         {"pl-0123", verdict.Unknown},
		"private 10/8":        {"10.1.0.0/16", verdict.Unreachable},
		"private 172.16/12":   {"172.20.0.0/16", verdict.Unreachable},
		"private 192.168/16":  {"192.168.1.0/24", verdict.Unreachable},
		"not a prefix at all": {"", verdict.Unknown},
		"wider than private":  {"10.0.0.0/7", verdict.Unknown},
	} {
		g := net(subnet("s", "s-1", "rt"), table("rt", "rt"), route("r", "rt", c.dest, graph.TargetOther, "tgw-1"))
		if f := one(t, g, "s"); f.Result != c.want {
			t.Errorf("%s: %+v, want %s", name, f, c.want)
		}
	}
}

func TestUnmodeledRouteBesideAnS3EndpointStillBlocksTheProof(t *testing.T) {
	g := net(subnet("s", "s-1", "rt"), table("rt", "rt"),
		endpoint("ep", "vpce-s3", "com.amazonaws.eu-north-1.s3", ""),
		route("r", "rt", "pl", graph.TargetGatewayEndpoint, "vpce-s3"),
		route("x", "rt", "pl-other", graph.TargetOther, "tgw-1"))
	if f := one(t, g, "s"); f.Result != verdict.Unknown {
		t.Fatalf("%+v", f)
	}
}

func TestUnmodeledRouteInTheNATSubnetIsUnknown(t *testing.T) {
	g := net(subnet("priv", "sp", "rp"), subnet("pub", "sb", "rb"), table("rp", "rp"), table("rb", "rb"),
		graph.Resource{Address: "nat", Type: graph.TypeNATGateway, ID: "nat-1", Subnet: "sb"},
		graph.Resource{Address: "igw", Type: graph.TypeInternetGateway, ID: "igw-1"},
		route("rd", "rp", "0.0.0.0/0", graph.TargetNATGateway, "nat-1"),
		route("ri", "rb", "0.0.0.0/0", graph.TargetInternetGateway, "igw-1"),
		route("rt", "rb", "198.51.100.0/24", graph.TargetOther, "tgw-9"))
	if f := one(t, g, "priv"); f.Result != verdict.Unknown {
		t.Fatalf("%+v", f)
	}
}

func TestLoadersKeepTheIDOfAnUnmodeledRouteTarget(t *testing.T) {
	g, _, err := loader.ParseTerraformPlan([]byte(`{"format_version":"1.2","resource_changes":[
	 {"address":"r1","type":"aws_route","change":{"actions":["create"],"after":{"route_table_id":"rt","destination_cidr_block":"1.0.0.0/8","transit_gateway_id":"tgw-1"}}},
	 {"address":"r2","type":"aws_route","change":{"actions":["create"],"after":{"route_table_id":"rt","destination_cidr_block":"2.0.0.0/8","vpc_peering_connection_id":"pcx-1"}}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if r := g.Resources[0]; r.TargetKind != graph.TargetTransitGateway || r.Target != "tgw-1" {
		t.Fatalf("%+v", r)
	}
	if r := g.Resources[1]; r.TargetKind != graph.TargetOther || r.Target != "pcx-1" {
		t.Fatalf("%+v", r)
	}
	c, _, err := loader.ParseCloudFormationTemplate([]byte(`{"Resources":{"R":{"Type":"AWS::EC2::Route","Properties":{"RouteTableId":"rt","DestinationCidrBlock":"1.0.0.0/8","TransitGatewayId":"tgw-2"}}}}`), loader.CFNOptions{}, "cloudformation")
	if err != nil {
		t.Fatal(err)
	}
	if r := c.Resources[0]; r.TargetKind != graph.TargetTransitGateway || r.Target != "tgw-2" {
		t.Fatalf("%+v", r)
	}
}

// Unknown is never reachable: across every fixture and synthetic graph in this package.
func TestUnknownEvidenceIsNeverStoredAsReachable(t *testing.T) {
	var graphs []*graph.Graph
	for _, n := range []string{"passing", "failing", "noroute", "nat", "nacl", "tgw", "firewall", "tgw-egress", "interface-endpoint", "privatelink", "v2/acl-allow", "v2/acl-deny", "v2/acl-partial"} {
		graphs = append(graphs, tf(t, n))
	}
	for _, f := range [][]graph.Resource{
		{subnet("s", "s", "")},
		{subnet("s", "s", "rt")},
		{subnet("s", "s", "rt"), table("rt", "rt"), route("d", "rt", "0.0.0.0/0", graph.TargetOther, "tgw-1")},
	} {
		graphs = append(graphs, net(f...))
	}
	for _, g := range graphs {
		for _, f := range EvaluateS3Reach(g) {
			if f.Result == verdict.Reachable && hasEvidence(f, "unknown:") {
				t.Fatalf("reachable finding carries unknown evidence: %+v", f)
			}
			if f.Result == verdict.Unknown && !hasEvidence(f, "unknown:") {
				t.Fatalf("unknown finding does not say why: %+v", f)
			}
		}
	}
}

// A rule that requires a proof treats unknown as a failure, for the path results the review reads.
func TestAProofRequiringRuleFailsOnUnknown(t *testing.T) {
	unknown := one(t, tf(t, "nacl"), "aws_subnet.private")
	for _, want := range []string{verdict.Reachable, verdict.Unreachable, verdict.Allow, verdict.Deny} {
		if unknown.Proves(want) {
			t.Fatalf("unknown proved %s", want)
		}
	}
	if !one(t, tf(t, "noroute"), "aws_subnet.private").Proves(verdict.Unreachable) {
		t.Fatal("an unreachable finding should prove unreachable")
	}
	if !one(t, tf(t, "passing"), "aws_subnet.private").Proves(verdict.Reachable) {
		t.Fatal("a reachable finding should prove reachable")
	}
	// "This bucket must have no path from the subnet" requires the proof unreachable.
	noPath := func(f verdict.Finding) bool { return f.Proves(verdict.Unreachable) }
	if noPath(one(t, tf(t, "tgw"), "aws_subnet.private")) {
		t.Fatal("a rule requiring unreachable passed on unknown")
	}
}

// --- Transit Gateway ---

func subnetOf(g *graph.Graph, address string) graph.Resource {
	for _, r := range g.Resources {
		if r.Address == address {
			return r
		}
	}
	return graph.Resource{}
}

func TestTransitGatewayEgressFixtureIsReachable(t *testing.T) {
	g := tf(t, "tgw-egress")
	f := one(t, g, "aws_subnet.app")
	want := []string{
		"subnet:aws_subnet.app", "route-table:aws_route_table.app", "route:aws_route.app_default",
		"transit-gateway:aws_ec2_transit_gateway.main", "tgw-attachment:aws_ec2_transit_gateway_vpc_attachment.spoke",
		"tgw-route-table:aws_ec2_transit_gateway_route_table.spokes", "tgw-route:aws_ec2_transit_gateway_route.spokes_default",
		"tgw-attachment:aws_ec2_transit_gateway_vpc_attachment.egress",
		"egress-subnet:aws_subnet.egress_attach", "route-table:aws_route_table.egress_attach", "route:aws_route.attach_default",
		"nat-gateway:aws_nat_gateway.egress", "subnet:aws_subnet.egress_public", "route-table:aws_route_table.egress_public",
		"route:aws_route.public_default", "internet-gateway:aws_internet_gateway.egress",
	}
	if f.Result != verdict.Reachable || !reflect.DeepEqual(f.Evidence, want) {
		t.Fatalf("%+v", f)
	}
	// The egress VPC's own subnets are judged on their own routes, as before.
	if e := one(t, g, "aws_subnet.egress_attach"); e.Result != verdict.Reachable {
		t.Fatalf("%+v", e)
	}
}

func tgwWorld(mutate func(g *graph.Graph)) *graph.Graph {
	g := &graph.Graph{Version: 1, Source: graph.Source{Kind: "terraform"}, Resources: []graph.Resource{
		{Address: "app", Type: graph.TypeSubnet, ID: "s-app", VPCID: "vpc-a", RouteTable: "rt-app"},
		{Address: "rt-app", Type: graph.TypeRouteTable, ID: "rt-app"},
		route("r-app", "rt-app", "0.0.0.0/0", graph.TargetTransitGateway, "tgw"),
		{Address: "tgw", Type: graph.TypeTransitGateway, ID: "tgw"},
		{Address: "att-a", Type: graph.TypeTransitGatewayAttachment, ID: "att-a", TransitGateway: "tgw", VPCID: "vpc-a", Subnets: []string{"s-app"}, RouteTable: "tgw-rt"},
		{Address: "att-e", Type: graph.TypeTransitGatewayAttachment, ID: "att-e", TransitGateway: "tgw", VPCID: "vpc-e", Subnets: []string{"s-e"}},
		{Address: "tgw-rt", Type: graph.TypeTransitGatewayRouteTable, ID: "tgw-rt", TransitGateway: "tgw"},
		{Address: "tgw-r", Type: graph.TypeTransitGatewayRoute, RouteTable: "tgw-rt", Destination: "0.0.0.0/0", Attachment: "att-e"},
		{Address: "s-e", Type: graph.TypeSubnet, ID: "s-e", VPCID: "vpc-e", RouteTable: "rt-e"},
		{Address: "s-pub", Type: graph.TypeSubnet, ID: "s-pub", VPCID: "vpc-e", RouteTable: "rt-pub"},
		{Address: "rt-e", Type: graph.TypeRouteTable, ID: "rt-e"},
		{Address: "rt-pub", Type: graph.TypeRouteTable, ID: "rt-pub"},
		route("r-e", "rt-e", "0.0.0.0/0", graph.TargetNATGateway, "nat"),
		route("r-pub", "rt-pub", "0.0.0.0/0", graph.TargetInternetGateway, "igw"),
		{Address: "nat", Type: graph.TypeNATGateway, ID: "nat", Subnet: "s-pub"},
		{Address: "igw", Type: graph.TypeInternetGateway, ID: "igw"},
	}}
	if mutate != nil {
		mutate(g)
	}
	return g
}

func drop(g *graph.Graph, address string) {
	var out []graph.Resource
	for _, r := range g.Resources {
		if r.Address != address {
			out = append(out, r)
		}
	}
	g.Resources = out
}

func set(g *graph.Graph, address string, f func(r *graph.Resource)) {
	for i := range g.Resources {
		if g.Resources[i].Address == address {
			f(&g.Resources[i])
		}
	}
}

func TestTransitGatewayPathAndEveryBreak(t *testing.T) {
	for name, c := range map[string]struct {
		mutate func(g *graph.Graph)
		want   string
		last   string
	}{
		"complete":                    {nil, verdict.Reachable, "internet-gateway:igw"},
		"Transit Gateway not in plan": {func(g *graph.Graph) { drop(g, "tgw") }, verdict.Unknown, "Transit Gateway tgw is not in the plan"},
		"subnet VPC not known":        {func(g *graph.Graph) { set(g, "app", func(r *graph.Resource) { r.VPCID = "" }) }, verdict.Unknown, "the subnet's VPC is not in the plan"},
		"no attachment for the VPC":   {func(g *graph.Graph) { drop(g, "att-a") }, verdict.Unknown, "no attachment of VPC vpc-a"},
		"default route table in use":  {func(g *graph.Graph) { set(g, "att-a", func(r *graph.Resource) { r.RouteTable = "" }) }, verdict.Unknown, "default route table, which the plan does not describe"},
		"default association disabled": {func(g *graph.Graph) {
			off := false
			set(g, "att-a", func(r *graph.Resource) { r.RouteTable = "" })
			set(g, "tgw", func(r *graph.Resource) { r.DefaultAssociation = &off })
		}, verdict.Unreachable, "missing:association of the attachment"},
		"route table not in plan":       {func(g *graph.Graph) { drop(g, "tgw-rt") }, verdict.Unknown, "Transit Gateway route table tgw-rt is not in the plan"},
		"no default route":              {func(g *graph.Graph) { drop(g, "tgw-r") }, verdict.Unreachable, "missing:default route in the Transit Gateway route table"},
		"blackhole":                     {func(g *graph.Graph) { set(g, "tgw-r", func(r *graph.Resource) { r.Blackhole = true }) }, verdict.Unreachable, "is a blackhole"},
		"egress attachment not in plan": {func(g *graph.Graph) { drop(g, "att-e") }, verdict.Unknown, "attachment att-e is not in the plan"},
		"egress attachment no subnets":  {func(g *graph.Graph) { set(g, "att-e", func(r *graph.Resource) { r.Subnets = nil }) }, verdict.Unknown, "egress attachment's subnets are not in the plan"},
		"egress subnet not in plan":     {func(g *graph.Graph) { drop(g, "s-e") }, verdict.Unknown, "egress subnet s-e is not in the plan"},
		"egress subnet no route table":  {func(g *graph.Graph) { set(g, "s-e", func(r *graph.Resource) { r.RouteTable = "" }) }, verdict.Unknown, "no route table in the plan"},
		"egress subnet no default":      {func(g *graph.Graph) { drop(g, "r-e") }, verdict.Unreachable, "missing:default route in the egress subnet's route table"},
		"egress NAT without internet":   {func(g *graph.Graph) { drop(g, "r-pub") }, verdict.Unreachable, "missing:default route in the NAT gateway's route table"},
		"egress default to a second Transit Gateway": {func(g *graph.Graph) {
			set(g, "r-e", func(r *graph.Resource) { r.TargetKind, r.Target = graph.TargetTransitGateway, "tgw2" })
		}, verdict.Unknown, "a second Transit Gateway hop is not modeled"},
		"egress unmodeled route": {func(g *graph.Graph) {
			g.Resources = append(g.Resources, route("x", "rt-e", "203.0.113.0/24", graph.TargetOther, "pcx-1"))
		}, verdict.Unknown, "VPC peering connection pcx-1 is not modeled"},
	} {
		f := one(t, tgwWorld(c.mutate), "app")
		if f.Result != c.want || !hasEvidence(f, c.last) {
			t.Errorf("%s: %+v, want %s with %q", name, f, c.want, c.last)
		}
	}
}

func TestTransitGatewayRoutesTheModelCannotFullyDescribeStayUnknown(t *testing.T) {
	// A VPN or peering attachment in the plan may add a default route the plan does not list.
	g := tgwWorld(func(g *graph.Graph) { drop(g, "tgw-r") })
	g.Skipped = []graph.Skipped{{Address: "vpn", Type: "aws_vpn_connection"}}
	f := one(t, g, "app")
	if f.Result != verdict.Unknown || !hasEvidence(f, "not modeled (peering, VPN, Direct Connect)") {
		t.Fatalf("%+v", f)
	}
	for _, typ := range []string{"aws_ec2_transit_gateway_peering_attachment", "aws_dx_gateway_association", "AWS::EC2::TransitGatewayPeeringAttachment", "aws_vpn_gateway"} {
		g := tgwWorld(func(g *graph.Graph) { drop(g, "tgw-r") })
		g.Skipped = []graph.Skipped{{Address: "x", Type: typ}}
		if f := one(t, g, "app"); f.Result != verdict.Unknown {
			t.Errorf("%s: %+v", typ, f)
		}
	}
	// With nothing opaque in the plan, a missing default route is a proved gap.
	if f := one(t, tgwWorld(func(g *graph.Graph) { drop(g, "tgw-r") }), "app"); f.Result != verdict.Unreachable {
		t.Errorf("%+v", f)
	}
}

func TestEveryEgressSubnetMustReach(t *testing.T) {
	both := func(g *graph.Graph) {
		set(g, "att-e", func(r *graph.Resource) { r.Subnets = []string{"s-e", "s-e2"} })
		g.Resources = append(g.Resources,
			graph.Resource{Address: "s-e2", Type: graph.TypeSubnet, ID: "s-e2", VPCID: "vpc-e", RouteTable: "rt-e2"},
			graph.Resource{Address: "rt-e2", Type: graph.TypeRouteTable, ID: "rt-e2"})
	}
	// Second subnet has no default route: one reaches, one does not -> not provable.
	f := one(t, tgwWorld(both), "app")
	if f.Result != verdict.Unknown || !hasEvidence(f, "unknown:the egress attachment's subnets do not all reach S3") {
		t.Fatalf("%+v", f)
	}
	// Both reach.
	f = one(t, tgwWorld(func(g *graph.Graph) {
		both(g)
		g.Resources = append(g.Resources, route("r-e2", "rt-e2", "0.0.0.0/0", graph.TargetNATGateway, "nat"))
	}), "app")
	if f.Result != verdict.Reachable {
		t.Fatalf("%+v", f)
	}
	// Neither reaches.
	f = one(t, tgwWorld(func(g *graph.Graph) { both(g); drop(g, "r-e") }), "app")
	if f.Result != verdict.Unreachable {
		t.Fatalf("%+v", f)
	}
}

func TestAGatewayEndpointInTheEgressVPCDoesNotServeTransitTraffic(t *testing.T) {
	g := tgwWorld(func(g *graph.Graph) {
		drop(g, "r-e")
		g.Resources = append(g.Resources,
			graph.Resource{Address: "ep", Type: graph.TypeVPCGatewayEndpoint, ID: "vpce-s3", Service: "com.amazonaws.eu-north-1.s3"},
			route("r-ep", "rt-e", "pl", graph.TargetGatewayEndpoint, "vpce-s3"))
	})
	f := one(t, g, "app")
	if f.Result != verdict.Unreachable || !hasEvidence(f, "gateway endpoint vpce-s3 does not serve traffic that arrives through a Transit Gateway") {
		t.Fatalf("%+v", f)
	}
	// The egress subnet itself, whose own traffic does use the endpoint, is still reachable.
	if e := one(t, g, "s-e"); e.Result != verdict.Reachable {
		t.Fatalf("%+v", e)
	}
}

func TestNonDefaultPublicRouteToATransitGatewayIsUnknownAndPrivateOnesAreIgnored(t *testing.T) {
	for dest, want := range map[string]string{"203.0.113.0/24": verdict.Unknown, "pl-123": verdict.Unknown, "10.50.0.0/16": verdict.Reachable} {
		g := tgwWorld(func(g *graph.Graph) {
			g.Resources = append(g.Resources, route("x", "rt-app", dest, graph.TargetTransitGateway, "tgw"))
		})
		if f := one(t, g, "app"); f.Result != want {
			t.Errorf("%s: %+v, want %s", dest, f, want)
		}
	}
}

func TestTransitGatewayCloudFormationGivesTheSameResultAsTerraform(t *testing.T) {
	tpl := `{"Resources":{
	 "AppSubnet":{"Type":"AWS::EC2::Subnet","Properties":{"VpcId":"vpc-a","CidrBlock":"10.1.1.0/24"}},
	 "AppRT":{"Type":"AWS::EC2::RouteTable","Properties":{"VpcId":"vpc-a"}},
	 "AppAssoc":{"Type":"AWS::EC2::SubnetRouteTableAssociation","Properties":{"SubnetId":{"Ref":"AppSubnet"},"RouteTableId":{"Ref":"AppRT"}}},
	 "AppDefault":{"Type":"AWS::EC2::Route","Properties":{"RouteTableId":{"Ref":"AppRT"},"DestinationCidrBlock":"0.0.0.0/0","TransitGatewayId":{"Ref":"Tgw"}}},
	 "Tgw":{"Type":"AWS::EC2::TransitGateway","Properties":{"DefaultRouteTableAssociation":"disable","DefaultRouteTablePropagation":"disable"}},
	 "AttA":{"Type":"AWS::EC2::TransitGatewayAttachment","Properties":{"TransitGatewayId":{"Ref":"Tgw"},"VpcId":"vpc-a","SubnetIds":[{"Ref":"AppSubnet"}]}},
	 "AttE":{"Type":"AWS::EC2::TransitGatewayAttachment","Properties":{"TransitGatewayId":{"Ref":"Tgw"},"VpcId":"vpc-e","SubnetIds":[{"Ref":"EgressSubnet"}]}},
	 "TgwRT":{"Type":"AWS::EC2::TransitGatewayRouteTable","Properties":{"TransitGatewayId":{"Ref":"Tgw"}}},
	 "TgwAssoc":{"Type":"AWS::EC2::TransitGatewayRouteTableAssociation","Properties":{"TransitGatewayAttachmentId":{"Ref":"AttA"},"TransitGatewayRouteTableId":{"Ref":"TgwRT"}}},
	 "TgwDefault":{"Type":"AWS::EC2::TransitGatewayRoute","Properties":{"TransitGatewayRouteTableId":{"Ref":"TgwRT"},"DestinationCidrBlock":"0.0.0.0/0","TransitGatewayAttachmentId":{"Ref":"AttE"}}},
	 "EgressSubnet":{"Type":"AWS::EC2::Subnet","Properties":{"VpcId":"vpc-e","CidrBlock":"10.2.1.0/24"}},
	 "EgressRT":{"Type":"AWS::EC2::RouteTable","Properties":{"VpcId":"vpc-e"}},
	 "EgressAssoc":{"Type":"AWS::EC2::SubnetRouteTableAssociation","Properties":{"SubnetId":{"Ref":"EgressSubnet"},"RouteTableId":{"Ref":"EgressRT"}}},
	 "EgressDefault":{"Type":"AWS::EC2::Route","Properties":{"RouteTableId":{"Ref":"EgressRT"},"DestinationCidrBlock":"0.0.0.0/0","NatGatewayId":{"Ref":"Nat"}}},
	 "PubSubnet":{"Type":"AWS::EC2::Subnet","Properties":{"VpcId":"vpc-e","CidrBlock":"10.2.0.0/24"}},
	 "PubRT":{"Type":"AWS::EC2::RouteTable","Properties":{"VpcId":"vpc-e"}},
	 "PubAssoc":{"Type":"AWS::EC2::SubnetRouteTableAssociation","Properties":{"SubnetId":{"Ref":"PubSubnet"},"RouteTableId":{"Ref":"PubRT"}}},
	 "PubDefault":{"Type":"AWS::EC2::Route","Properties":{"RouteTableId":{"Ref":"PubRT"},"DestinationCidrBlock":"0.0.0.0/0","GatewayId":{"Ref":"Igw"}}},
	 "Igw":{"Type":"AWS::EC2::InternetGateway"},
	 "Nat":{"Type":"AWS::EC2::NatGateway","Properties":{"SubnetId":{"Ref":"PubSubnet"}}}}}`
	g, _, err := loader.ParseCloudFormationTemplate([]byte(tpl), loader.CFNOptions{}, "cloudformation")
	if err != nil {
		t.Fatal(err)
	}
	if f := one(t, g, "AppSubnet"); f.Result != verdict.Reachable {
		t.Fatalf("%+v", f)
	}
}

func TestExistingV1FixturesAreUnchangedWithNoTransitGatewayPresent(t *testing.T) {
	want := map[string]string{"passing": verdict.Reachable, "noroute": verdict.Unreachable, "nat": verdict.Reachable, "failing": verdict.Unknown}
	for name, result := range want {
		g := tf(t, name)
		for _, r := range g.Resources {
			if strings.Contains(r.Type, "transit_gateway") {
				t.Fatalf("%s has a Transit Gateway", name)
			}
		}
		if f := one(t, g, "aws_subnet.private"); f.Result != result {
			t.Errorf("%s: %+v, want %s", name, f, result)
		}
	}
}

func TestTerraformLoaderReadsTheTransitGatewayResources(t *testing.T) {
	g := tf(t, "tgw-egress")
	var tgw, att, rt, rte graph.Resource
	for _, r := range g.Resources {
		switch r.Address {
		case "aws_ec2_transit_gateway.main":
			tgw = r
		case "aws_ec2_transit_gateway_vpc_attachment.spoke":
			att = r
		case "aws_ec2_transit_gateway_route_table.spokes":
			rt = r
		case "aws_ec2_transit_gateway_route.spokes_default":
			rte = r
		}
	}
	if tgw.DefaultAssociation == nil || *tgw.DefaultAssociation {
		t.Fatalf("default association = %v, want disabled", tgw.DefaultAssociation)
	}
	if att.RouteTable != "tgw-rtb-spokes" || att.TransitGateway != "tgw-1" || att.VPCID != "vpc-spoke" || !reflect.DeepEqual(att.Subnets, []string{"subnet-app"}) {
		t.Fatalf("%+v", att)
	}
	if rt.TransitGateway != "tgw-1" || rte.Attachment != "tgw-attach-egress" || rte.Destination != "0.0.0.0/0" {
		t.Fatalf("rt=%+v rte=%+v", rt, rte)
	}
	// Associations and propagations are folded in, not skipped.
	if len(g.Skipped) != 0 {
		t.Fatalf("skipped = %+v", g.Skipped)
	}
}

// --- interface endpoints and PrivateLink ---

func TestInterfaceEndpointFixtureIsReachableThroughItsSubnetAndSecurityGroup(t *testing.T) {
	g := tf(t, "interface-endpoint")
	f := one(t, g, "aws_subnet.private")
	want := []string{"subnet:aws_subnet.private", "interface-endpoint:aws_vpc_endpoint.s3", "endpoint-subnet:aws_subnet.endpoints",
		"security-group:aws_security_group.endpoint (ingress TCP 443 from 10.0.0.0/16)"}
	if f.Result != verdict.Reachable || !reflect.DeepEqual(f.Evidence, want) {
		t.Fatalf("%+v", f)
	}
}

func TestPrivateLinkServiceThePlanDoesNotDescribeStaysUnknown(t *testing.T) {
	f := one(t, tf(t, "privatelink"), "aws_subnet.private")
	if f.Result != verdict.Unknown || !hasEvidence(f, "PrivateLink endpoint aws_vpc_endpoint.partner to service com.amazonaws.vpce.eu-north-1.vpce-svc-0123456789abcdef0 is not described in the plan; it could proxy S3") {
		t.Fatalf("%+v", f)
	}
}

func ifaceWorld(mutate func(g *graph.Graph)) *graph.Graph {
	yes, no := true, false
	_ = no
	g := &graph.Graph{Version: 1, Source: graph.Source{Kind: "terraform"}, Resources: []graph.Resource{
		{Address: "app", Type: graph.TypeSubnet, ID: "s-app", VPCID: "vpc-1", CIDRBlock: "10.0.1.0/24", RouteTable: "rt"},
		{Address: "rt", Type: graph.TypeRouteTable, ID: "rt"},
		{Address: "ep-subnet", Type: graph.TypeSubnet, ID: "s-ep", VPCID: "vpc-1", CIDRBlock: "10.0.2.0/24"},
		{Address: "ep", Type: graph.TypeVPCInterfaceEndpoint, ID: "vpce-1", VPCID: "vpc-1", Service: "com.amazonaws.eu-north-1.s3",
			Subnets: []string{"s-ep"}, SecurityGroups: []string{"sg-1"}, PrivateDNS: &yes},
		{Address: "sg", Type: graph.TypeSecurityGroup, ID: "sg-1", Rules: []graph.SGRule{{Direction: "ingress", Protocol: "tcp", FromPort: intp(443), ToPort: intp(443), CIDRBlocks: []string{"10.0.0.0/16"}}}},
	}}
	if mutate != nil {
		mutate(g)
	}
	return g
}

func intp(n int) *int { return &n }

func TestInterfaceEndpointEveryBreak(t *testing.T) {
	no := false
	for name, c := range map[string]struct {
		mutate func(g *graph.Graph)
		want   string
		last   string
	}{
		"complete":                    {nil, verdict.Reachable, "security-group:sg ("},
		"endpoint subnet not in plan": {func(g *graph.Graph) { drop(g, "ep-subnet") }, verdict.Unknown, "unknown:the endpoint's subnets are not in the plan"},
		"endpoint without subnets":    {func(g *graph.Graph) { set(g, "ep", func(r *graph.Resource) { r.Subnets = nil }) }, verdict.Unknown, "endpoint's subnets are not in the plan"},
		"private DNS off":             {func(g *graph.Graph) { set(g, "ep", func(r *graph.Resource) { r.PrivateDNS = &no }) }, verdict.Unknown, "private DNS is not enabled"},
		"private DNS not given":       {func(g *graph.Graph) { set(g, "ep", func(r *graph.Resource) { r.PrivateDNS = nil }) }, verdict.Unknown, "whether private DNS is enabled is not in the plan"},
		"custom endpoint policy": {func(g *graph.Graph) {
			set(g, "ep", func(r *graph.Resource) {
				r.Policy = json.RawMessage(`{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"*"}]}`)
			})
		}, verdict.Unknown, "interface endpoint policy does not allow every S3 action"},
		"no security group named":       {func(g *graph.Graph) { set(g, "ep", func(r *graph.Resource) { r.SecurityGroups = nil }) }, verdict.Unknown, "the VPC default applies"},
		"security group not in plan":    {func(g *graph.Graph) { drop(g, "sg") }, verdict.Unknown, "security group sg-1 is not in the plan"},
		"subnet CIDR not in plan":       {func(g *graph.Graph) { set(g, "app", func(r *graph.Resource) { r.CIDRBlock = "" }) }, verdict.Unknown, "the subnet's CIDR is not in the plan"},
		"VPC of the subnet not in plan": {func(g *graph.Graph) { set(g, "app", func(r *graph.Resource) { r.VPCID = "" }) }, verdict.Unknown, "VPC of the subnet or the endpoint is not in the plan"},
		"SG allows another CIDR": {func(g *graph.Graph) {
			set(g, "sg", func(r *graph.Resource) { r.Rules[0].CIDRBlocks = []string{"192.168.0.0/16"} })
		}, verdict.Unreachable, "blocked:no security group on the endpoint allows TCP 443 from the subnet"},
		"SG allows another port": {func(g *graph.Graph) {
			set(g, "sg", func(r *graph.Resource) { r.Rules[0].FromPort, r.Rules[0].ToPort = intp(80), intp(80) })
		}, verdict.Unreachable, "blocked:"},
		"SG allows another protocol": {func(g *graph.Graph) { set(g, "sg", func(r *graph.Resource) { r.Rules[0].Protocol = "udp" }) }, verdict.Unreachable, "blocked:"},
		"SG only has an egress rule": {func(g *graph.Graph) { set(g, "sg", func(r *graph.Resource) { r.Rules[0].Direction = "egress" }) }, verdict.Unreachable, "blocked:"},
		"SG source is a security group": {func(g *graph.Graph) {
			set(g, "sg", func(r *graph.Resource) {
				r.Rules[0].CIDRBlocks, r.Rules[0].SecurityGroup = nil, []string{"sg-workload"}
			})
		}, verdict.Unknown, "a security group on the endpoint cannot be proved to allow TCP 443 from the subnet"},
		"SG source is a prefix list": {func(g *graph.Graph) {
			set(g, "sg", func(r *graph.Resource) { r.Rules[0].CIDRBlocks, r.Rules[0].PrefixLists = nil, []string{"pl-1"} })
		}, verdict.Unknown, "a security group on the endpoint cannot be proved"},
		"all traffic rule": {func(g *graph.Graph) {
			set(g, "sg", func(r *graph.Resource) { r.Rules[0].Protocol, r.Rules[0].FromPort, r.Rules[0].ToPort = "-1", nil, nil })
		}, verdict.Reachable, "ingress TCP 443 from 10.0.0.0/16"},
		"endpoint in another VPC": {func(g *graph.Graph) { set(g, "ep", func(r *graph.Resource) { r.VPCID = "vpc-other" }) }, verdict.Unreachable, "missing:route to S3"},
		"endpoint for another service": {func(g *graph.Graph) {
			set(g, "ep", func(r *graph.Resource) { r.Service = "com.amazonaws.eu-north-1.ec2" })
		}, verdict.Unreachable, "missing:route to S3"},
		"deleted endpoint": {func(g *graph.Graph) { set(g, "ep", func(r *graph.Resource) { r.Change = "delete" }) }, verdict.Unreachable, "missing:route to S3"},
	} {
		f := one(t, ifaceWorld(c.mutate), "app")
		if f.Result != c.want || !hasEvidence(f, c.last) {
			t.Errorf("%s: %+v, want %s with %q", name, f, c.want, c.last)
		}
	}
}

func TestOneSecurityGroupThatAllowsIsEnoughAndAMaybeBeatsABlock(t *testing.T) {
	two := func(second graph.SGRule) *graph.Graph {
		return ifaceWorld(func(g *graph.Graph) {
			set(g, "ep", func(r *graph.Resource) { r.SecurityGroups = []string{"sg-1", "sg-2"} })
			g.Resources = append(g.Resources, graph.Resource{Address: "sg2", Type: graph.TypeSecurityGroup, ID: "sg-2", Rules: []graph.SGRule{second}})
			set(g, "sg", func(r *graph.Resource) { r.Rules[0].CIDRBlocks = []string{"192.168.0.0/16"} })
		})
	}
	if f := one(t, two(graph.SGRule{Direction: "ingress", Protocol: "tcp", FromPort: intp(443), ToPort: intp(443), CIDRBlocks: []string{"10.0.0.0/8"}}), "app"); f.Result != verdict.Reachable {
		t.Fatalf("%+v", f)
	}
	if f := one(t, two(graph.SGRule{Direction: "ingress", Protocol: "tcp", FromPort: intp(443), ToPort: intp(443), SecurityGroup: []string{"sg-x"}}), "app"); f.Result != verdict.Unknown {
		t.Fatalf("%+v", f)
	}
}

func TestSecurityGroupRulesFromSeparateResourcesAreApplied(t *testing.T) {
	g := ifaceWorld(func(g *graph.Graph) {
		set(g, "sg", func(r *graph.Resource) { r.Rules = nil })
	})
	if f := one(t, g, "app"); f.Result != verdict.Unreachable {
		t.Fatalf("with no rule at all: %+v", f)
	}
	g.Resources = append(g.Resources, graph.Resource{Address: "rule", Type: graph.TypeSecurityGroupRule, SecurityGroup: "sg-1",
		Rule: &graph.SGRule{Direction: "ingress", Protocol: "tcp", FromPort: intp(443), ToPort: intp(443), CIDRBlocks: []string{"10.0.0.0/16"}}})
	if f := one(t, g, "app"); f.Result != verdict.Reachable {
		t.Fatalf("with a rule resource: %+v", f)
	}
}

func TestAnInterfaceEndpointDoesNotNeedARouteAndBaseResultsStillHold(t *testing.T) {
	// No route table at all for the subnet: the interface endpoint still proves the path.
	g := ifaceWorld(func(g *graph.Graph) { set(g, "app", func(r *graph.Resource) { r.RouteTable = "" }) })
	if f := one(t, g, "app"); f.Result != verdict.Reachable {
		t.Fatalf("%+v", f)
	}
	// A path proved by a gateway endpoint route is not downgraded by an unprovable interface endpoint.
	g = ifaceWorld(func(g *graph.Graph) {
		set(g, "ep", func(r *graph.Resource) { r.SecurityGroups = nil })
		g.Resources = append(g.Resources,
			graph.Resource{Address: "gw", Type: graph.TypeVPCGatewayEndpoint, ID: "vpce-gw", Service: "com.amazonaws.eu-north-1.s3"},
			route("r", "rt", "pl", graph.TargetGatewayEndpoint, "vpce-gw"))
	})
	if f := one(t, g, "app"); f.Result != verdict.Reachable || !hasEvidence(f, "gateway-endpoint:gw") {
		t.Fatalf("%+v", f)
	}
}

func TestPrivateLinkKinds(t *testing.T) {
	for service, want := range map[string]string{
		"com.amazonaws.eu-north-1.ec2":                verdict.Unreachable, // another AWS service: not S3
		"com.amazonaws.vpce.eu-north-1.vpce-svc-0abc": verdict.Unknown,
		"vendor.example.service":                      verdict.Unknown,
		"com.amazonaws.${AWS::Region}.s3":             verdict.Unknown,
		"com.amazonaws.eu-north-1.s3":                 verdict.Unknown, // an S3 interface endpoint that cannot be proved (no SG named)
	} {
		g := ifaceWorld(func(g *graph.Graph) {
			set(g, "ep", func(r *graph.Resource) { r.Service, r.SecurityGroups = service, nil })
		})
		if f := one(t, g, "app"); f.Result != want {
			t.Errorf("%s: %+v, want %s", service, f, want)
		}
	}
	// A PrivateLink endpoint in another VPC does not count for this subnet.
	g := ifaceWorld(func(g *graph.Graph) {
		set(g, "ep", func(r *graph.Resource) { r.Service, r.VPCID = "vendor.example.service", "vpc-other" })
	})
	if f := one(t, g, "app"); f.Result != verdict.Unreachable {
		t.Errorf("%+v", f)
	}
}

func TestInterfaceEndpointCloudFormationGivesTheSameResult(t *testing.T) {
	tpl := `{"Resources":{
	 "Sub":{"Type":"AWS::EC2::Subnet","Properties":{"VpcId":"vpc-1","CidrBlock":"10.0.1.0/24"}},
	 "EpSub":{"Type":"AWS::EC2::Subnet","Properties":{"VpcId":"vpc-1","CidrBlock":"10.0.2.0/24"}},
	 "Sg":{"Type":"AWS::EC2::SecurityGroup","Properties":{"VpcId":"vpc-1","SecurityGroupIngress":[{"IpProtocol":"tcp","FromPort":443,"ToPort":443,"CidrIp":"10.0.0.0/16"}]}},
	 "Ep":{"Type":"AWS::EC2::VPCEndpoint","Properties":{"VpcEndpointType":"Interface","VpcId":"vpc-1","ServiceName":"com.amazonaws.eu-north-1.s3",
	   "SubnetIds":[{"Ref":"EpSub"}],"SecurityGroupIds":[{"Fn::GetAtt":["Sg","GroupId"]}],"PrivateDnsEnabled":true}}}}`
	g, _, err := loader.ParseCloudFormationTemplate([]byte(tpl), loader.CFNOptions{}, "cloudformation")
	if err != nil {
		t.Fatal(err)
	}
	if f := one(t, g, "Sub"); f.Result != verdict.Reachable {
		t.Fatalf("%+v", f)
	}
}

func TestV1FixturesWithNeitherKeepTheirVerdicts(t *testing.T) {
	for name, want := range map[string]string{"passing": verdict.Reachable, "noroute": verdict.Unreachable, "nat": verdict.Reachable, "failing": verdict.Unknown, "tgw-egress": verdict.Reachable} {
		g := tf(t, name)
		for _, r := range g.Resources {
			if r.Type == graph.TypeVPCInterfaceEndpoint {
				t.Fatalf("%s has an interface endpoint", name)
			}
		}
		subject := "aws_subnet.private"
		if name == "tgw-egress" {
			subject = "aws_subnet.app"
		}
		if f := one(t, g, subject); f.Result != want {
			t.Errorf("%s: %+v, want %s", name, f, want)
		}
	}
}

// --- network ACLs ---

func ent(n int, dir, action, proto, cidr string, from, to int) graph.ACLEntry {
	e := graph.ACLEntry{RuleNumber: intp(n), Direction: dir, Action: action, Protocol: proto, CIDRBlock: cidr}
	if proto == "tcp" || proto == "udp" {
		e.FromPort, e.ToPort = intp(from), intp(to)
	}
	return e
}

var (
	outAllow = ent(100, "egress", "allow", "tcp", "0.0.0.0/0", 443, 443)
	inAllow  = ent(100, "ingress", "allow", "tcp", "0.0.0.0/0", 1024, 65535)
)

// aclWorld is a subnet that reaches S3 through a gateway endpoint route, with one ACL on it.
func aclWorld(entries []graph.ACLEntry, stated ...string) *graph.Graph {
	return &graph.Graph{Version: 1, Source: graph.Source{Kind: "terraform"}, Resources: []graph.Resource{
		{Address: "app", Type: graph.TypeSubnet, ID: "s-app", RouteTable: "rt"},
		{Address: "rt", Type: graph.TypeRouteTable, ID: "rt"},
		endpoint("ep", "vpce-s3", "com.amazonaws.eu-north-1.s3", ""),
		route("r", "rt", "pl", graph.TargetGatewayEndpoint, "vpce-s3"),
		{Address: "acl", Type: graph.TypeNetworkACL, ID: "acl-1", Subnets: []string{"s-app"}, Entries: entries, StatedDirections: stated},
	}}
}

func bothStated(entries ...graph.ACLEntry) *graph.Graph {
	return aclWorld(entries, "egress", "ingress")
}

func TestFullyStatedACLFixturesDecideThePath(t *testing.T) {
	allow := one(t, tf(t, "v2/acl-allow"), "aws_subnet.private")
	if allow.Result != verdict.Reachable || !hasEvidence(allow, "network-acl:aws_network_acl.private (egress rule 100 allow)") || !hasEvidence(allow, "network-acl:aws_network_acl.private (ingress rule 100 allow)") {
		t.Fatalf("%+v", allow)
	}
	deny := one(t, tf(t, "v2/acl-deny"), "aws_subnet.private")
	if deny.Result != verdict.Unreachable || !hasEvidence(deny, "network-acl:aws_network_acl.private (egress rule 90 deny)") ||
		!hasEvidence(deny, "blocked:network ACL aws_network_acl.private does not allow outbound TCP 443 to S3") {
		t.Fatalf("%+v", deny)
	}
	partial := one(t, tf(t, "v2/acl-partial"), "aws_subnet.private")
	if partial.Result != verdict.Unknown || !hasEvidence(partial, "does not state the ingress direction") {
		t.Fatalf("%+v", partial)
	}
}

func TestACLDecidesFirstMatchByRuleNumberInBothDirections(t *testing.T) {
	for name, c := range map[string]struct {
		g    *graph.Graph
		want string
		ev   string
	}{
		"allow both":                            {bothStated(outAllow, inAllow), verdict.Reachable, ""},
		"outbound stated empty is deny-all":     {bothStated(inAllow), verdict.Unreachable, "egress implicit deny"},
		"inbound stated empty blocks the reply": {bothStated(outAllow), verdict.Unreachable, "does not allow the reply"},
		"a deny with a lower number wins":       {bothStated(ent(90, "egress", "deny", "tcp", "0.0.0.0/0", 443, 443), outAllow, inAllow), verdict.Unreachable, "egress rule 90 deny"},
		"an allow with a lower number wins":     {bothStated(ent(90, "egress", "allow", "tcp", "0.0.0.0/0", 443, 443), ent(100, "egress", "deny", "tcp", "0.0.0.0/0", 443, 443), inAllow), verdict.Reachable, "egress rule 90 allow"},
		"entries listed out of order":           {bothStated(outAllow, ent(90, "egress", "deny", "tcp", "0.0.0.0/0", 443, 443), inAllow), verdict.Unreachable, "egress rule 90 deny"},
		"inbound deny before the allow":         {bothStated(outAllow, ent(50, "ingress", "deny", "tcp", "0.0.0.0/0", 1024, 65535), inAllow), verdict.Unreachable, "ingress rule 50 deny"},
		"all protocols and ports":               {bothStated(ent(100, "egress", "allow", "-1", "0.0.0.0/0", 0, 0), ent(100, "ingress", "allow", "-1", "0.0.0.0/0", 0, 0)), verdict.Reachable, ""},
		"a port range that contains 443":        {bothStated(ent(100, "egress", "allow", "tcp", "0.0.0.0/0", 400, 500), ent(100, "ingress", "allow", "tcp", "0.0.0.0/0", 0, 65535)), verdict.Reachable, ""},
		"udp entries do not match TCP":          {bothStated(ent(100, "egress", "allow", "udp", "0.0.0.0/0", 443, 443), inAllow), verdict.Unreachable, "egress implicit deny"},
		"another port does not match":           {bothStated(ent(100, "egress", "allow", "tcp", "0.0.0.0/0", 80, 80), inAllow), verdict.Unreachable, "egress implicit deny"},
		"IPv6 entries do not match IPv4 S3":     {bothStated(graph.ACLEntry{RuleNumber: intp(100), Direction: "egress", Action: "allow", Protocol: "tcp", IPv6CIDR: "::/0", FromPort: intp(443), ToPort: intp(443)}, inAllow), verdict.Unreachable, "egress implicit deny"},
		"private ranges cannot contain S3":      {bothStated(ent(50, "egress", "deny", "tcp", "10.0.0.0/8", 443, 443), outAllow, inAllow), verdict.Reachable, "egress rule 100 allow"},
	} {
		f := one(t, c.g, "app")
		if f.Result != c.want || (c.ev != "" && !hasEvidence(f, c.ev)) {
			t.Errorf("%s: %+v, want %s with %q", name, f, c.want, c.ev)
		}
	}
}

func TestACLThePlanDoesNotFullyStateIsUnknown(t *testing.T) {
	partialEntry := graph.ACLEntry{Direction: "egress", Partial: true}
	for name, c := range map[string]struct {
		g  *graph.Graph
		ev string
	}{
		"outbound not stated":                 {aclWorld([]graph.ACLEntry{inAllow}, "ingress"), "does not state the egress direction"},
		"inbound not stated":                  {aclWorld([]graph.ACLEntry{outAllow}, "egress"), "does not state the ingress direction"},
		"no direction stated":                 {aclWorld(nil), "does not state the egress direction"},
		"a partial entry":                     {bothStated(outAllow, inAllow, partialEntry), "that the plan does not fully state"},
		"a partial entry with a number":       {bothStated(outAllow, inAllow, graph.ACLEntry{RuleNumber: intp(50), Direction: "egress", Partial: true}), "egress rule 50"},
		"partial port coverage decides first": {bothStated(outAllow, ent(50, "ingress", "allow", "tcp", "0.0.0.0/0", 32768, 60999), inAllow), "cannot be matched"},
		"a public CIDR that may cover S3":     {bothStated(ent(100, "egress", "allow", "tcp", "52.0.0.0/8", 443, 443), inAllow), "cannot be matched"},
		"a public deny before the allow":      {bothStated(ent(50, "egress", "deny", "tcp", "52.0.0.0/8", 443, 443), outAllow, inAllow), "cannot be matched"},
		"an unparsable CIDR":                  {bothStated(ent(100, "egress", "allow", "tcp", "not-a-cidr", 443, 443), inAllow), "cannot be matched"},
	} {
		f := one(t, c.g, "app")
		if f.Result != verdict.Unknown || !hasEvidence(f, c.ev) {
			t.Errorf("%s: %+v, want unknown with %q", name, f, c.ev)
		}
	}
}

func TestMissingAssociationIsUnknown(t *testing.T) {
	g := bothStated(outAllow, inAllow)
	set(g, "acl", func(r *graph.Resource) { r.Subnets = []string{"s-other"} })
	f := one(t, g, "app")
	if f.Result != verdict.Unknown || !hasEvidence(f, "is not associated with a network ACL in the plan") {
		t.Fatalf("%+v", f)
	}
	// The ACL may be named by the subnet's address as well as its id.
	set(g, "acl", func(r *graph.Resource) { r.Subnets = []string{"app"} })
	if f := one(t, g, "app"); f.Result != verdict.Reachable {
		t.Fatalf("%+v", f)
	}
}

func TestANATPathCrossesBothSubnetsACLs(t *testing.T) {
	nat := func(natACL []graph.ACLEntry, natStated []string) *graph.Graph {
		return &graph.Graph{Version: 1, Source: graph.Source{Kind: "terraform"}, Resources: []graph.Resource{
			subnet("priv", "sp", "rp"), subnet("pub", "sb", "rb"), table("rp", "rp"), table("rb", "rb"),
			{Address: "nat", Type: graph.TypeNATGateway, ID: "nat-1", Subnet: "sb"},
			{Address: "igw", Type: graph.TypeInternetGateway, ID: "igw-1"},
			route("rd", "rp", "0.0.0.0/0", graph.TargetNATGateway, "nat-1"),
			route("ri", "rb", "0.0.0.0/0", graph.TargetInternetGateway, "igw-1"),
			{Address: "acl-priv", Type: graph.TypeNetworkACL, ID: "acl-p", Subnets: []string{"sp"}, Entries: []graph.ACLEntry{outAllow, inAllow}, StatedDirections: []string{"egress", "ingress"}},
			{Address: "acl-pub", Type: graph.TypeNetworkACL, ID: "acl-b", Subnets: []string{"sb"}, Entries: natACL, StatedDirections: natStated},
		}}
	}
	if f := one(t, nat([]graph.ACLEntry{outAllow, inAllow}, []string{"egress", "ingress"}), "priv"); f.Result != verdict.Reachable ||
		!hasEvidence(f, "network-acl:acl-priv (egress rule 100 allow)") || !hasEvidence(f, "network-acl:acl-pub (egress rule 100 allow)") {
		t.Fatalf("both ACLs allow: %+v", f)
	}
	if f := one(t, nat([]graph.ACLEntry{inAllow}, []string{"egress", "ingress"}), "priv"); f.Result != verdict.Unreachable || !hasEvidence(f, "blocked:network ACL acl-pub") {
		t.Fatalf("the NAT subnet's ACL denies: %+v", f)
	}
	if f := one(t, nat(nil, nil), "priv"); f.Result != verdict.Unknown {
		t.Fatalf("the NAT subnet's ACL is not stated: %+v", f)
	}
	// A block on one subnet beats an unknown on the other.
	g := nat([]graph.ACLEntry{inAllow}, []string{"ingress"})
	set(g, "acl-priv", func(r *graph.Resource) {
		r.Entries = []graph.ACLEntry{inAllow}
		r.StatedDirections = []string{"egress", "ingress"}
	})
	if f := one(t, g, "priv"); f.Result != verdict.Unreachable {
		t.Fatalf("%+v", f)
	}
}

func aclOn(address string, subnets []string, entries ...graph.ACLEntry) graph.Resource {
	return graph.Resource{Address: address, Type: graph.TypeNetworkACL, ID: address, Subnets: subnets, Entries: entries, StatedDirections: []string{"egress", "ingress"}}
}

func TestATransitGatewayPathIsJudgedByTheACLsOfTheSubnetsItCrosses(t *testing.T) {
	allow := func(g *graph.Graph) {
		g.Resources = append(g.Resources,
			aclOn("acl-app", []string{"s-app"}, outAllow, inAllow),
			aclOn("acl-e", []string{"s-e"}, outAllow, inAllow),
			aclOn("acl-pub", []string{"s-pub"}, outAllow, inAllow))
	}
	if f := one(t, tgwWorld(allow), "app"); f.Result != verdict.Reachable || !hasEvidence(f, "network-acl:acl-e (egress rule 100 allow)") {
		t.Fatalf("every crossed subnet allows: %+v", f)
	}
	// An ACL on a subnet the path does not enter changes nothing.
	other := tgwWorld(func(g *graph.Graph) {
		allow(g)
		g.Resources = append(g.Resources,
			graph.Resource{Address: "other", Type: graph.TypeSubnet, ID: "s-other", VPCID: "vpc-a"},
			aclOn("acl-other", []string{"s-other"}))
	})
	if f := one(t, other, "app"); f.Result != verdict.Reachable || hasEvidence(f, "acl-other") {
		t.Fatalf("an unrelated ACL: %+v", f)
	}
	// A crossed subnet the plan does not tie to an ACL leaves the path unknown.
	noACL := tgwWorld(func(g *graph.Graph) {
		g.Resources = append(g.Resources, aclOn("acl-app", []string{"s-app"}, outAllow, inAllow))
	})
	if f := one(t, noACL, "app"); f.Result != verdict.Unknown || !hasEvidence(f, "subnet s-e is not associated with a network ACL") {
		t.Fatalf("attachment subnet without an ACL: %+v", f)
	}
	// An ACL that denies on a crossed attachment subnet blocks the path.
	deny := tgwWorld(func(g *graph.Graph) {
		allow(g)
		set(g, "acl-e", func(r *graph.Resource) { r.Entries = []graph.ACLEntry{inAllow} })
	})
	if f := one(t, deny, "app"); f.Result != verdict.Unreachable || !hasEvidence(f, "blocked:network ACL acl-e") {
		t.Fatalf("egress attachment subnet denies: %+v", f)
	}
	// An attachment that names no subnets cannot be judged.
	nameless := tgwWorld(func(g *graph.Graph) {
		allow(g)
		set(g, "att-a", func(r *graph.Resource) { r.Subnets = nil })
	})
	if f := one(t, nameless, "app"); f.Result != verdict.Unknown || !hasEvidence(f, "subnets of Transit Gateway attachment att-a are not in the plan") {
		t.Fatalf("attachment without subnets: %+v", f)
	}
	// Subnets of one attachment are a group: one that denies and one that allows is not decided.
	mixed := tgwWorld(func(g *graph.Graph) {
		allow(g)
		g.Resources = append(g.Resources,
			graph.Resource{Address: "s-e2", Type: graph.TypeSubnet, ID: "s-e2", VPCID: "vpc-e", RouteTable: "rt-e"},
			aclOn("acl-e2", []string{"s-e2"}, inAllow))
		set(g, "att-e", func(r *graph.Resource) { r.Subnets = []string{"s-e", "s-e2"} })
	})
	if f := one(t, mixed, "app"); f.Result != verdict.Unknown || !hasEvidence(f, "do not all decide the same way") {
		t.Fatalf("mixed attachment subnets: %+v", f)
	}
}

func TestAnInterfaceEndpointPathIsJudgedByTheACLsOfTheSubnetsItCrosses(t *testing.T) {
	toEP := ent(100, "egress", "allow", "tcp", "10.0.2.0/24", 443, 443)
	fromEP := ent(100, "ingress", "allow", "tcp", "10.0.2.0/24", 1024, 65535)
	toApp := ent(100, "egress", "allow", "tcp", "10.0.1.0/24", 1024, 65535)
	fromApp := ent(100, "ingress", "allow", "tcp", "10.0.1.0/24", 443, 443)
	world := func(epEntries ...graph.ACLEntry) *graph.Graph {
		return ifaceWorld(func(g *graph.Graph) {
			g.Resources = append(g.Resources,
				aclOn("acl-app", []string{"s-app"}, toEP, fromEP),
				aclOn("acl-ep", []string{"s-ep"}, epEntries...))
		})
	}
	if f := one(t, world(fromApp, toApp), "app"); f.Result != verdict.Reachable || !hasEvidence(f, "network-acl:acl-ep (ingress rule 100 allow)") {
		t.Fatalf("private rules allow: %+v", f)
	}
	if f := one(t, world(fromApp), "app"); f.Result != verdict.Unreachable || !hasEvidence(f, "blocked:network ACL acl-ep does not allow the reply") {
		t.Fatalf("the endpoint subnet drops the reply: %+v", f)
	}
	// An ACL on a subnet the path does not enter changes nothing.
	other := ifaceWorld(func(g *graph.Graph) {
		g.Resources = append(g.Resources,
			graph.Resource{Address: "other", Type: graph.TypeSubnet, ID: "s-other", VPCID: "vpc-1", CIDRBlock: "10.0.3.0/24"},
			aclOn("acl-app", []string{"s-app"}, outAllow, inAllow),
			aclOn("acl-ep", []string{"s-ep"}, ent(100, "ingress", "allow", "tcp", "0.0.0.0/0", 443, 443), ent(100, "egress", "allow", "tcp", "0.0.0.0/0", 1024, 65535)),
			aclOn("acl-other", []string{"s-other"}))
	})
	if f := one(t, other, "app"); f.Result != verdict.Reachable || hasEvidence(f, "acl-other") {
		t.Fatalf("an unrelated ACL: %+v", f)
	}
	// An endpoint subnet with no ACL in the plan leaves the path unknown.
	noEP := ifaceWorld(func(g *graph.Graph) {
		g.Resources = append(g.Resources, aclOn("acl-app", []string{"s-app"}, toEP, fromEP))
	})
	if f := one(t, noEP, "app"); f.Result != verdict.Unknown || !hasEvidence(f, "subnet ep-subnet is not associated with a network ACL") {
		t.Fatalf("endpoint subnet without an ACL: %+v", f)
	}
	// Traffic inside one subnet is not filtered.
	same := ifaceWorld(func(g *graph.Graph) {
		g.Resources = append(g.Resources, aclOn("acl-app", []string{"s-app"}))
		set(g, "ep", func(r *graph.Resource) { r.Subnets = []string{"s-app"} })
	})
	if f := one(t, same, "app"); f.Result != verdict.Reachable {
		t.Fatalf("same subnet: %+v", f)
	}
}

func TestAFullyStatedACLDoesNotRescueAnUnreachableOrUnknownPath(t *testing.T) {
	g := bothStated(outAllow, inAllow)
	drop(g, "r") // no route to S3
	if f := one(t, g, "app"); f.Result != verdict.Unreachable {
		t.Fatalf("%+v", f)
	}
	g = bothStated(outAllow, inAllow)
	set(g, "ep", func(r *graph.Resource) {
		r.Policy = json.RawMessage(`{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"*"}]}`)
	})
	if f := one(t, g, "app"); f.Result != verdict.Unknown {
		t.Fatalf("%+v", f)
	}
}

func TestAPlanWithNoACLKeepsTheV1Verdict(t *testing.T) {
	g := bothStated(outAllow, inAllow)
	drop(g, "acl")
	if f := one(t, g, "app"); f.Result != verdict.Reachable || hasEvidence(f, "network-acl") {
		t.Fatalf("%+v", f)
	}
	// A deleted ACL is not part of the plan's state.
	g = bothStated(ent(100, "egress", "deny", "tcp", "0.0.0.0/0", 443, 443))
	set(g, "acl", func(r *graph.Resource) { r.Change = "delete" })
	if f := one(t, g, "app"); f.Result != verdict.Reachable {
		t.Fatalf("%+v", f)
	}
}

func TestAnACLResourceTheModelDoesNotReadKeepsTheV1RuleEvenBesideAModeledOne(t *testing.T) {
	g := bothStated(outAllow, inAllow)
	g.Skipped = []graph.Skipped{{Address: "aws_default_network_acl.d", Type: "aws_default_network_acl"}}
	f := one(t, g, "app")
	if f.Result != verdict.Unknown || !hasEvidence(f, "unknown:network ACL aws_default_network_acl.d is not modeled") {
		t.Fatalf("%+v", f)
	}
}

func TestACLUnknownIsNeverStoredAsReachable(t *testing.T) {
	var gs []*graph.Graph
	for _, n := range []string{"v2/acl-allow", "v2/acl-deny", "v2/acl-partial", "nacl", "v2/passing"} {
		gs = append(gs, tf(t, n))
	}
	for _, e := range [][]graph.ACLEntry{nil, {outAllow}, {outAllow, inAllow}, {ent(100, "egress", "allow", "tcp", "52.0.0.0/8", 443, 443), inAllow}} {
		gs = append(gs, bothStated(e...), aclWorld(e, "egress"))
	}
	for _, g := range gs {
		for _, f := range EvaluateS3Reach(g) {
			if f.Result == verdict.Reachable && (hasEvidence(f, "unknown:") || hasEvidence(f, "blocked:")) {
				t.Fatalf("a reachable finding carries unknown or blocked evidence: %+v", f)
			}
			if f.Result == verdict.Unknown && !hasEvidence(f, "unknown:") {
				t.Fatalf("an unknown finding does not say why: %+v", f)
			}
		}
	}
}

func TestV2ACLGraphsFromCloudFormationAndCDKGiveTheSameResult(t *testing.T) {
	opts := loader.CFNOptions{AccountID: "111111111111", Region: "eu-north-1"}
	cfn, _, err := loader.LoadCloudFormationChangeSet(filepath.Join(fixtures, "v2/cloudformation/passing/changeset.json"), filepath.Join(fixtures, "v2/cloudformation/passing/template.json"), opts)
	if err != nil {
		t.Fatal(err)
	}
	cdk, _, err := loader.LoadCDKSynth(filepath.Join(fixtures, "v2/cdk/passing"), loader.CFNOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for name, g := range map[string]*graph.Graph{"change set": cfn, "cdk": cdk} {
		fs := EvaluateS3Reach(g)
		if len(fs) != 1 || fs[0].Result != verdict.Reachable || !hasEvidence(fs[0], "(egress rule 100 allow)") {
			t.Errorf("%s: %+v", name, fs)
		}
	}
}

// --- prefix lists the plan states ---

func prefixList(id string, cidrs ...string) graph.Resource {
	return graph.Resource{Address: "pl-" + id, Type: graph.TypePrefixList, ID: id, CIDRs: cidrs}
}

func TestARouteToAPrefixListIsJudgedByTheCIDRsThePlanStates(t *testing.T) {
	for name, c := range map[string]struct {
		lists []graph.Resource
		want  string
	}{
		"every CIDR is private":              {[]graph.Resource{prefixList("pl-0123", "10.1.0.0/16", "192.168.1.0/24")}, verdict.Unreachable},
		"one CIDR is public":                 {[]graph.Resource{prefixList("pl-0123", "10.1.0.0/16", "203.0.113.0/24")}, verdict.Unknown},
		"an IPv6 CIDR":                       {[]graph.Resource{prefixList("pl-0123", "2001:db8::/32")}, verdict.Unknown},
		"the plan states no CIDR":            {[]graph.Resource{prefixList("pl-0123")}, verdict.Unknown},
		"the list is not in the plan":        {nil, verdict.Unknown},
		"a CIDR that does not parse":         {[]graph.Resource{prefixList("pl-0123", "10.1.0.0/16", "${Cidr}")}, verdict.Unknown},
		"an AWS-managed list is not private": {[]graph.Resource{prefixList("pl-other", "10.1.0.0/16")}, verdict.Unknown},
	} {
		rs := append([]graph.Resource{subnet("s", "s-1", "rt"), table("rt", "rt"), route("r", "rt", "pl-0123", graph.TargetOther, "tgw-1")}, c.lists...)
		if f := one(t, net(rs...), "s"); f.Result != c.want {
			t.Errorf("%s: %+v, want %s", name, f, c.want)
		}
	}
}

func TestASecurityGroupRuleThatNamesAPrefixListIsMatchedLikeACIDR(t *testing.T) {
	sg := func(list ...graph.Resource) *graph.Graph {
		return ifaceWorld(func(g *graph.Graph) {
			set(g, "sg", func(r *graph.Resource) {
				r.Rules = []graph.SGRule{{Direction: "ingress", Protocol: "tcp", FromPort: intp(443), ToPort: intp(443), PrefixLists: []string{"pl-1"}}}
			})
			g.Resources = append(g.Resources, list...)
		})
	}
	for name, c := range map[string]struct {
		g    *graph.Graph
		want string
		ev   string
	}{
		"the list holds the subnet":      {sg(prefixList("pl-1", "10.0.0.0/16")), verdict.Reachable, "ingress TCP 443 from 10.0.0.0/16 in prefix list pl-1"},
		"the list holds another subnet":  {sg(prefixList("pl-1", "192.168.0.0/16")), verdict.Unreachable, "blocked:no security group on the endpoint allows TCP 443 from the subnet"},
		"the list covers part of it":     {sg(prefixList("pl-1", "10.0.1.128/25")), verdict.Unknown, "which covers only part of the subnet"},
		"the plan states no CIDR":        {sg(prefixList("pl-1")), verdict.Unknown, "whose CIDRs the plan does not state"},
		"the list is not in the plan":    {sg(), verdict.Unknown, "whose CIDRs the plan does not state"},
		"a later CIDR holds the subnet":  {sg(prefixList("pl-1", "192.168.0.0/16", "10.0.0.0/8")), verdict.Reachable, "in prefix list pl-1"},
		"part of it, then a whole match": {sg(prefixList("pl-1", "10.0.1.128/25", "10.0.0.0/16")), verdict.Reachable, "10.0.0.0/16 in prefix list pl-1"},
	} {
		f := one(t, c.g, "app")
		if f.Result != c.want || !hasEvidence(f, c.ev) {
			t.Errorf("%s: %+v, want %s with %q", name, f, c.want, c.ev)
		}
		if f.Result == verdict.Reachable && hasUnknown(f.Evidence) {
			t.Errorf("%s: a reachable finding carries unknown evidence: %+v", name, f)
		}
	}
}

// --- paths to KMS, Secrets Manager, and DynamoDB ---

func svcFinding(t *testing.T, g *graph.Graph, subject, name string) verdict.Finding {
	t.Helper()
	for _, f := range EvaluateServiceReach(g) {
		if f.Subject == subject && f.Resource == name {
			return f
		}
	}
	t.Fatalf("no %s finding for %s", name, subject)
	return verdict.Finding{}
}

func TestEverySubnetGetsAPathFindingForEachDataService(t *testing.T) {
	g := net(subnet("a", "s-a", "rt"), subnet("b", "s-b", "rt"), table("rt", "rt"))
	fs := EvaluateServiceReach(g)
	if len(fs) != 6 {
		t.Fatalf("%d findings, want 6: %+v", len(fs), fs)
	}
	for _, f := range fs {
		want := "path:" + f.Subject + ":reach-" + f.Resource + ":" + f.Resource
		if f.ID != want || f.Kind != verdict.KindPath || f.Action != "reach-"+f.Resource ||
			(f.Resource != "kms" && f.Resource != "secretsmanager" && f.Resource != "dynamodb") {
			t.Errorf("%+v", f)
		}
	}
	// The S3 finding is the same as before.
	if f := one(t, g, "a"); f.ID != "path:a:reach-s3:s3" || f.Action != Action || f.Resource != Resource {
		t.Fatalf("%+v", f)
	}
}

func TestTheS3GatewayEndpointDoesNotProveAPathToKMSSecretsManagerOrDynamoDB(t *testing.T) {
	g := net(subnet("s", "s-1", "rt"), table("rt", "rt"),
		endpoint("ep", "vpce-s3", "com.amazonaws.eu-north-1.s3", ""),
		route("r", "rt", "pl", graph.TargetGatewayEndpoint, "vpce-s3"))
	if f := one(t, g, "s"); f.Result != verdict.Reachable {
		t.Fatalf("s3: %+v", f)
	}
	for _, name := range []string{"kms", "secretsmanager", "dynamodb"} {
		f := svcFinding(t, g, "s", name)
		if f.Result != verdict.Unreachable || !hasEvidence(f, "missing:route to ") {
			t.Errorf("%s: %+v", name, f)
		}
	}
}

func TestANATPathProvesEveryServiceAndAnACLOnItIsJudgedForThatService(t *testing.T) {
	g := func(extra ...graph.Resource) *graph.Graph {
		return net(append([]graph.Resource{
			subnet("priv", "sp", "rp"), subnet("pub", "sb", "rb"), table("rp", "rp"), table("rb", "rb"),
			{Address: "nat", Type: graph.TypeNATGateway, ID: "nat-1", Subnet: "sb"},
			{Address: "igw", Type: graph.TypeInternetGateway, ID: "igw-1"},
			route("rd", "rp", "0.0.0.0/0", graph.TargetNATGateway, "nat-1"),
			route("ri", "rb", "0.0.0.0/0", graph.TargetInternetGateway, "igw-1"),
		}, extra...)...)
	}
	for _, name := range []string{"kms", "secretsmanager", "dynamodb"} {
		if f := svcFinding(t, g(), "priv", name); f.Result != verdict.Reachable || !hasEvidence(f, "nat-gateway:nat") {
			t.Errorf("%s: %+v", name, f)
		}
	}
	// An ACL on the NAT subnet that drops the reply blocks the path, and the evidence names the service.
	f := svcFinding(t, g(
		aclOn("acl-priv", []string{"sp"}, outAllow, inAllow),
		aclOn("acl-pub", []string{"sb"}, inAllow)), "priv", "kms")
	if f.Result != verdict.Unreachable || !hasEvidence(f, "does not allow outbound TCP 443 to KMS") {
		t.Fatalf("%+v", f)
	}
}

func ifaceWorldFor(service string, mutate func(g *graph.Graph)) *graph.Graph {
	return ifaceWorld(func(g *graph.Graph) {
		set(g, "ep", func(r *graph.Resource) { r.Service = service })
		if mutate != nil {
			mutate(g)
		}
	})
}

func TestAnInterfaceEndpointForTheServiceProvesItsPath(t *testing.T) {
	for _, c := range []struct{ name, service string }{
		{"kms", "com.amazonaws.eu-north-1.kms"},
		{"secretsmanager", "com.amazonaws.eu-north-1.secretsmanager"},
		{"dynamodb", "com.amazonaws.eu-north-1.dynamodb"},
	} {
		g := ifaceWorldFor(c.service, nil)
		f := svcFinding(t, g, "app", c.name)
		if f.Result != verdict.Reachable || !hasEvidence(f, "interface-endpoint:ep") || hasUnknown(f.Evidence) {
			t.Errorf("%s: %+v", c.name, f)
		}
		// The endpoint serves its own service only.
		for _, other := range []string{"kms", "secretsmanager", "dynamodb"} {
			if other == c.name {
				continue
			}
			if f := svcFinding(t, g, "app", other); f.Result != verdict.Unreachable {
				t.Errorf("a %s endpoint gave %s: %+v", c.name, other, f)
			}
		}
		// Its facts decide it: a security group that does not allow the subnet blocks, an unstated one is unknown.
		blocked := ifaceWorldFor(c.service, func(g *graph.Graph) {
			set(g, "sg", func(r *graph.Resource) { r.Rules[0].CIDRBlocks = []string{"192.168.0.0/16"} })
		})
		if f := svcFinding(t, blocked, "app", c.name); f.Result != verdict.Unreachable {
			t.Errorf("%s blocked: %+v", c.name, f)
		}
		nosg := ifaceWorldFor(c.service, func(g *graph.Graph) { drop(g, "sg") })
		if f := svcFinding(t, nosg, "app", c.name); f.Result != verdict.Unknown {
			t.Errorf("%s unstated: %+v", c.name, f)
		}
	}
}

func TestAnEndpointPolicyIsJudgedForTheServicesActions(t *testing.T) {
	kmsAll := `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"kms:*","Resource":"*"}]}`
	s3Only := `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:*","Resource":"*"}]}`
	kmsDeny := `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"*","Resource":"*"},{"Effect":"Deny","Principal":"*","Action":"kms:*","Resource":"*"}]}`
	for name, c := range map[string]struct{ policy, want string }{
		"full for the service":      {kmsAll, verdict.Reachable},
		"an S3 policy is not KMS's": {s3Only, verdict.Unknown},
		"a deny of every action":    {kmsDeny, verdict.Unreachable},
	} {
		g := ifaceWorldFor("com.amazonaws.eu-north-1.kms", func(g *graph.Graph) {
			set(g, "ep", func(r *graph.Resource) { r.Policy = json.RawMessage(c.policy) })
		})
		if f := svcFinding(t, g, "app", "kms"); f.Result != c.want {
			t.Errorf("%s: %+v, want %s", name, f, c.want)
		}
	}
}

func TestADynamoDBGatewayEndpointRouteProvesItsPath(t *testing.T) {
	g := func(policy string) *graph.Graph {
		return net(subnet("s", "s-1", "rt"), table("rt", "rt"),
			endpoint("ep", "vpce-d", "com.amazonaws.eu-north-1.dynamodb", policy),
			route("r", "rt", "pl", graph.TargetGatewayEndpoint, "vpce-d"))
	}
	if f := svcFinding(t, g(""), "s", "dynamodb"); f.Result != verdict.Reachable || !hasEvidence(f, "gateway-endpoint:ep") {
		t.Fatalf("%+v", f)
	}
	deny := `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"*","Resource":"*"},{"Effect":"Deny","Principal":"*","Action":"dynamodb:*","Resource":"*"}]}`
	if f := svcFinding(t, g(deny), "s", "dynamodb"); f.Result != verdict.Unreachable || !hasEvidence(f, "blocked:gateway endpoint policy denies the DynamoDB actions") {
		t.Fatalf("%+v", f)
	}
	getOnly := `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"dynamodb:GetItem","Resource":"*"}]}`
	if f := svcFinding(t, g(getOnly), "s", "dynamodb"); f.Result != verdict.Unknown {
		t.Fatalf("%+v", f)
	}
	// It does not serve KMS.
	if f := svcFinding(t, g(""), "s", "kms"); f.Result != verdict.Unreachable {
		t.Fatalf("%+v", f)
	}
}

func TestAPrivateLinkEndpointKeepsADataServicePathUnknown(t *testing.T) {
	g := ifaceWorldFor("com.amazonaws.vpce.eu-north-1.vpce-svc-0123456789abcdef0", nil)
	if f := svcFinding(t, g, "app", "kms"); f.Result != verdict.Unknown || !hasEvidence(f, "could proxy S3") {
		t.Fatalf("%+v", f)
	}
}

func TestADataServicePathIsNeverReachableWithUnknownEvidence(t *testing.T) {
	for _, g := range []*graph.Graph{tf(t, "passing"), tf(t, "tgw-egress"), tf(t, "interface-endpoint"), tf(t, "v2/passing"), tf(t, "nat"), tf(t, "firewall")} {
		for _, f := range EvaluateServiceReach(g) {
			if f.Result == verdict.Reachable && (hasUnknown(f.Evidence) || hasEvidence(f, "blocked:")) {
				t.Fatalf("%+v", f)
			}
			if f.Result == verdict.Unknown && !hasUnknown(f.Evidence) {
				t.Fatalf("an unknown finding does not say why: %+v", f)
			}
		}
	}
}

func TestInterfaceEndpointPartialCIDROverlapIsUnknownNotUnreachable(t *testing.T) {
	p := 443
	g := ifaceWorldFor("com.amazonaws.eu-north-1.kms", func(g *graph.Graph) {
		set(g, "sg", func(r *graph.Resource) {
			r.Rules = []graph.SGRule{{
				Direction: "ingress", Protocol: "tcp", FromPort: &p, ToPort: &p,
				CIDRBlocks: []string{"10.0.1.5/32"}, // inside 10.0.1.0/24, covers only part of subnet
			}}
		})
	})
	f := svcFinding(t, g, "app", "kms")
	if f.Result != verdict.Unknown || !hasEvidence(f, "covers only part of the subnet") {
		t.Fatalf("partial SG CIDR overlap = %+v, want unknown", f)
	}
}

func TestEvaluateAllMatchesIndividualEvaluators(t *testing.T) {
	g := tf(t, "v2/passing")
	want := append(EvaluateS3Reach(g), EvaluateServiceReach(g)...)
	verdict.Sort(want)
	got := EvaluateAll(g)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("EvaluateAll differs from S3+Service evaluators:\ngot  %+v\nwant %+v", got, want)
	}
}
