package loader

import (
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

var update = flag.Bool("update", false, "rewrite golden graphs from the loader")

const (
	fixtures = "../../test/fixtures"
	golden   = "../../test/golden"
)

func normalize(t *testing.T, v any) any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestFixturesMatchGoldenGraphs(t *testing.T) {
	for _, name := range []string{"passing", "failing"} {
		t.Run(name, func(t *testing.T) {
			g, err := LoadTerraformPlan(filepath.Join(fixtures, name, "plan.json"))
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(golden, name+".graph.json")
			if *update {
				b, _ := json.MarshalIndent(g, "", "  ")
				if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var want any
			if err := json.Unmarshal(raw, &want); err != nil {
				t.Fatal(err)
			}
			if got := normalize(t, g); !reflect.DeepEqual(got, want) {
				t.Fatalf("graph differs from %s; rerun with -update if intended", path)
			}
		})
	}
}

func TestUnsupportedTypesAreSkippedNotNodes(t *testing.T) {
	g, err := LoadTerraformPlan(filepath.Join(fixtures, "passing", "plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(g.Skipped) != 1 || g.Skipped[0].Type != "aws_cloudwatch_log_group" {
		t.Fatalf("skipped = %+v", g.Skipped)
	}
	for _, r := range g.Resources {
		if r.Address == g.Skipped[0].Address {
			t.Fatal("skipped resource became a node")
		}
	}
}

func TestInterfaceEndpointIsSkipped(t *testing.T) {
	g, err := ParseTerraformPlan([]byte(`{"format_version":"1.2","resource_changes":[
	  {"address":"aws_vpc_endpoint.i","type":"aws_vpc_endpoint","change":{"actions":["create"],"after":{"vpc_endpoint_type":"Interface"}}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(g.Resources) != 0 || len(g.Skipped) != 1 {
		t.Fatalf("resources=%d skipped=%d", len(g.Resources), len(g.Skipped))
	}
}

func TestPlanOnlyChangingSkippedTypesStillLoads(t *testing.T) {
	g, err := ParseTerraformPlan([]byte(`{"format_version":"1.2","resource_changes":[
	  {"address":"x.y","type":"aws_lambda_function","change":{"actions":["create"],"after":{}}}]}`))
	if err != nil || len(g.Resources) != 0 || len(g.Skipped) != 1 {
		t.Fatalf("g=%+v err=%v", g, err)
	}
}

func TestNotATerraformPlanIsInvalid(t *testing.T) {
	for name, in := range map[string]string{
		"not json":         "this is not json",
		"empty":            "",
		"json array":       "[]",
		"no resource list": `{"format_version":"1.2"}`,
		"no version":       `{"resource_changes":[]}`,
		"bad policy json":  `{"format_version":"1.2","resource_changes":[{"address":"a","type":"aws_s3_bucket_policy","change":{"actions":["create"],"after":{"bucket":"b","policy":"{nope"}}}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseTerraformPlan([]byte(in)); !errors.Is(err, ErrInvalidPlan) {
				t.Fatalf("err = %v, want ErrInvalidPlan", err)
			}
		})
	}
}

func TestMissingFileIsNotAnInvalidPlanError(t *testing.T) {
	_, err := LoadTerraformPlan("does-not-exist.json")
	if err == nil || errors.Is(err, ErrInvalidPlan) {
		t.Fatalf("err = %v", err)
	}
}

func TestSecurityGroupAndNATFields(t *testing.T) {
	g, err := ParseTerraformPlan([]byte(`{"format_version":"1.2","resource_changes":[
	 {"address":"aws_security_group.s","type":"aws_security_group","change":{"actions":["create"],"after":{"id":"sg-1","vpc_id":"vpc-1",
	   "ingress":[{"protocol":"tcp","from_port":443,"to_port":443,"cidr_blocks":["10.0.0.0/8"]}],
	   "egress":[{"protocol":"-1","from_port":0,"to_port":0,"cidr_blocks":["0.0.0.0/0"]}]}}},
	 {"address":"aws_security_group_rule.r","type":"aws_security_group_rule","change":{"actions":["create"],"after":{"security_group_id":"sg-1","type":"ingress","protocol":"tcp","from_port":22,"to_port":22,"cidr_blocks":["0.0.0.0/0"]}}},
	 {"address":"aws_nat_gateway.n","type":"aws_nat_gateway","change":{"actions":["create"],"after":{"id":"nat-1","subnet_id":"subnet-1"}}},
	 {"address":"aws_route.r","type":"aws_route","change":{"actions":["create"],"after":{"route_table_id":"rtb-1","destination_cidr_block":"0.0.0.0/0","nat_gateway_id":"nat-1"}}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	sg, rule, nat, route := g.Resources[0], g.Resources[1], g.Resources[2], g.Resources[3]
	if len(sg.Rules) != 2 || sg.Rules[0].Direction != "ingress" || *sg.Rules[0].FromPort != 443 || sg.Rules[1].Direction != "egress" {
		t.Fatalf("sg rules = %+v", sg.Rules)
	}
	if rule.SecurityGroup != "sg-1" || rule.Rule == nil || rule.Rule.Direction != "ingress" || *rule.Rule.FromPort != 22 {
		t.Fatalf("sg rule = %+v", rule)
	}
	if nat.Subnet != "subnet-1" || route.TargetKind != "nat_gateway" || route.Target != "nat-1" {
		t.Fatalf("nat=%+v route=%+v", nat, route)
	}
}
