package path

import (
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"reflect"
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
	for _, name := range []string{"passing", "failing", "noroute", "nat"} {
		t.Run(name, func(t *testing.T) {
			v := verdict.New(EvaluateS3Reach(tf(t, name)))
			path := filepath.Join(golden, "path-"+name+".verdict.json")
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
