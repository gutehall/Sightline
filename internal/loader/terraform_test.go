package loader

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/gutehall/Sightline/internal/graph"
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
	for _, name := range []string{"passing", "failing", "secret", "tgw-egress", "interface-endpoint"} {
		t.Run(name, func(t *testing.T) {
			g, _, err := LoadTerraformPlan(filepath.Join(fixtures, name, "plan.json"))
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
	g, _, err := LoadTerraformPlan(filepath.Join(fixtures, "passing", "plan.json"))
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

func TestInterfaceEndpointIsANodeAndOtherEndpointTypesAreSkipped(t *testing.T) {
	g, _, err := ParseTerraformPlan([]byte(`{"format_version":"1.2","resource_changes":[
	  {"address":"aws_vpc_endpoint.i","type":"aws_vpc_endpoint","change":{"actions":["create"],"after":{"id":"vpce-i","vpc_id":"vpc-1","vpc_endpoint_type":"Interface",
	    "service_name":"com.amazonaws.eu-north-1.s3","subnet_ids":["subnet-a"],"security_group_ids":["sg-1"],"private_dns_enabled":true}}},
	  {"address":"aws_vpc_endpoint.g","type":"aws_vpc_endpoint","change":{"actions":["create"],"after":{"vpc_endpoint_type":"GatewayLoadBalancer"}}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(g.Resources) != 1 || len(g.Skipped) != 1 || g.Skipped[0].Address != "aws_vpc_endpoint.g" {
		t.Fatalf("resources=%d skipped=%+v", len(g.Resources), g.Skipped)
	}
	e := g.Resources[0]
	if e.Type != "vpc_interface_endpoint" || e.Service != "com.amazonaws.eu-north-1.s3" || len(e.Subnets) != 1 || len(e.SecurityGroups) != 1 || e.PrivateDNS == nil || !*e.PrivateDNS {
		t.Fatalf("%+v", e)
	}
}

func TestNewerSecurityGroupRuleResources(t *testing.T) {
	g, _, err := ParseTerraformPlan([]byte(`{"format_version":"1.2","resource_changes":[
	  {"address":"aws_vpc_security_group_ingress_rule.a","type":"aws_vpc_security_group_ingress_rule","change":{"actions":["create"],"after":{"security_group_id":"sg-1","ip_protocol":"tcp","from_port":443,"to_port":443,"cidr_ipv4":"10.0.0.0/16"}}},
	  {"address":"aws_vpc_security_group_egress_rule.b","type":"aws_vpc_security_group_egress_rule","change":{"actions":["create"],"after":{"security_group_id":"sg-1","ip_protocol":"-1","referenced_security_group_id":"sg-2"}}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	in, out := g.Resources[0], g.Resources[1]
	if in.SecurityGroup != "sg-1" || in.Rule.Direction != "ingress" || *in.Rule.FromPort != 443 || in.Rule.CIDRBlocks[0] != "10.0.0.0/16" {
		t.Fatalf("%+v %+v", in, in.Rule)
	}
	if out.Rule.Direction != "egress" || out.Rule.SecurityGroup[0] != "sg-2" || len(g.Skipped) != 0 {
		t.Fatalf("%+v %+v", out, g.Skipped)
	}
}

func TestPlanOnlyChangingSkippedTypesStillLoads(t *testing.T) {
	g, _, err := ParseTerraformPlan([]byte(`{"format_version":"1.2","resource_changes":[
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
			if _, _, err := ParseTerraformPlan([]byte(in)); !errors.Is(err, ErrInvalidPlan) {
				t.Fatalf("err = %v, want ErrInvalidPlan", err)
			}
		})
	}
}

func TestMissingFileIsNotAnInvalidPlanError(t *testing.T) {
	_, _, err := LoadTerraformPlan("does-not-exist.json")
	if err == nil || errors.Is(err, ErrInvalidPlan) {
		t.Fatalf("err = %v", err)
	}
}

func TestSecurityGroupAndNATFields(t *testing.T) {
	g, _, err := ParseTerraformPlan([]byte(`{"format_version":"1.2","resource_changes":[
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

const akia = "AKIAIOSFODNN7EXAMPLE"

func TestSecretTagIsDroppedAndRecorded(t *testing.T) {
	g, rep, err := LoadTerraformPlan(filepath.Join(fixtures, "secret", "plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Dropped) != 1 || rep.Dropped[0].Address != "aws_s3_bucket.data" || rep.Dropped[0].Path != "after.tags.Owner" {
		t.Fatalf("dropped = %+v", rep.Dropped)
	}
	out, _ := json.Marshal(struct {
		G *graph.Graph
		R *Report
	}{g, rep})
	if bytes.Contains(out, []byte("AKIA")) {
		t.Fatalf("secret leaked into graph or report: %s", out)
	}
	if len(g.Resources) != 1 || g.Resources[0].Name != "sightline-data" {
		t.Fatalf("resources = %+v", g.Resources)
	}
}

func TestSecretInRequiredFieldIsInvalid(t *testing.T) {
	pem := "-----BEGIN RSA PRIV" + "ATE KEY-----"
	for name, after := range map[string]string{
		"policy":      `{"bucket":"b","policy":"` + pem + `"}`,
		"bucket name": `{"bucket":"` + akia + `","policy":"{}"}`,
	} {
		t.Run(name, func(t *testing.T) {
			in := `{"format_version":"1.2","resource_changes":[{"address":"aws_s3_bucket_policy.p","type":"aws_s3_bucket_policy","change":{"actions":["create"],"after":` + after + `}}]}`
			_, _, err := ParseTerraformPlan([]byte(in))
			if !errors.Is(err, ErrInvalidPlan) || !errors.Is(err, errSecretRequired) {
				t.Fatalf("err = %v", err)
			}
			if strings.Contains(err.Error(), "AKIA") || strings.Contains(err.Error(), "PRIVATE KEY") {
				t.Fatalf("error leaks the secret: %v", err)
			}
		})
	}
}

func TestSecretInAddressIsInvalidWithoutEcho(t *testing.T) {
	in := `{"format_version":"1.2","resource_changes":[{"address":"x.` + akia + `","type":"aws_s3_bucket","change":{"actions":["create"],"after":{}}}]}`
	_, _, err := ParseTerraformPlan([]byte(in))
	if !errors.Is(err, ErrInvalidPlan) || strings.Contains(err.Error(), "AKIA") {
		t.Fatalf("err = %v", err)
	}
}

func TestSecretInNestedValuesKeysAndLists(t *testing.T) {
	in := `{"format_version":"1.2","resource_changes":[{"address":"aws_security_group.s","type":"aws_security_group","change":{"actions":["create"],"after":{
	  "id":"sg-1","description":"` + akia + `","ingress":[{"protocol":"tcp","cidr_blocks":["10.0.0.0/8","` + akia + `"]}],
	  "tags":{"` + akia + `":"v"}}}}]}`
	g, rep, err := ParseTerraformPlan([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Dropped) != 3 {
		t.Fatalf("dropped = %+v", rep.Dropped)
	}
	if got := g.Resources[0].Rules[0].CIDRBlocks; len(got) != 1 || got[0] != "10.0.0.0/8" {
		t.Fatalf("cidr_blocks = %v", got)
	}
	for _, d := range rep.Dropped {
		if strings.Contains(d.Path, "AKIA") {
			t.Fatalf("path leaks the secret: %q", d.Path)
		}
	}
}

func TestSummaryPrintsNamesAndCountsOnly(t *testing.T) {
	g, rep, err := LoadTerraformPlan(filepath.Join(fixtures, "secret", "plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	rep.WriteSummary(&buf, g)
	want := "skipped type: aws_cloudwatch_log_group (2)\ndropped 1 secret-shaped value(s)\n"
	if buf.String() != want {
		t.Fatalf("summary = %q, want %q", buf.String(), want)
	}
}

func TestSensitiveValuesAreDroppedBeforeTheGraphIsBuilt(t *testing.T) {
	in := `{"format_version":"1.2","resource_changes":[{"address":"aws_security_group.s","type":"aws_security_group","change":{"actions":["create"],
	"after":{"id":"sg-1","description":"hunter2-description","ingress":[{"protocol":"tcp","cidr_blocks":["10.0.0.0/8","203.0.113.9"]}],
	  "tags":{"Owner":"hunter2-owner","Team":"platform"}},
	"after_sensitive":{"description":true,"ingress":[{"cidr_blocks":[false,true]}],"tags":{"Owner":true}}}}]}`
	g, rep, err := ParseTerraformPlan([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"after.description": true, "after.ingress[0].cidr_blocks[1]": true, "after.tags.Owner": true}
	if len(rep.Dropped) != len(want) {
		t.Fatalf("dropped = %+v", rep.Dropped)
	}
	for _, d := range rep.Dropped {
		if d.Address != "aws_security_group.s" || !want[d.Path] {
			t.Fatalf("unexpected drop %+v", d)
		}
	}
	out, _ := json.Marshal(struct {
		G *graph.Graph
		R *Report
	}{g, rep})
	for _, v := range []string{"hunter2", "203.0.113.9"} {
		if bytes.Contains(out, []byte(v)) {
			t.Fatalf("a sensitive value %q is in the graph or the report: %s", v, out)
		}
	}
	if got := g.Resources[0].Rules[0].CIDRBlocks; len(got) != 1 || got[0] != "10.0.0.0/8" {
		t.Fatalf("cidr_blocks = %v", got)
	}
	if !bytes.Contains(out, []byte("sg-1")) {
		t.Fatalf("an unmarked value was lost: %s", out)
	}
}

func TestSensitiveRequiredFieldFailsTheLoadWithoutEchoingIt(t *testing.T) {
	in := `{"format_version":"1.2","resource_changes":[{"address":"aws_s3_bucket_policy.p","type":"aws_s3_bucket_policy","change":{"actions":["create"],
	"after":{"bucket":"b","policy":"{\"Statement\":[]} hunter2"},"after_sensitive":{"policy":true}}}]}`
	_, _, err := ParseTerraformPlan([]byte(in))
	if !errors.Is(err, ErrInvalidPlan) || !errors.Is(err, errSecretRequired) || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("err = %v", err)
	}
}

func TestATemporaryAccessKeyIdIsDroppedLikeALongLivedOne(t *testing.T) {
	asia := "ASIA" + "IOSFODNN7EXAMPLE"
	in := `{"format_version":"1.2","resource_changes":[{"address":"aws_s3_bucket.b","type":"aws_s3_bucket","change":{"actions":["create"],"after":{"bucket":"b","tags":{"Key":"` + asia + `","Short":"ASIA123"}}}}]}`
	g, rep, err := ParseTerraformPlan([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Dropped) != 1 || rep.Dropped[0].Path != "after.tags.Key" {
		t.Fatalf("dropped = %+v", rep.Dropped)
	}
	if out, _ := json.Marshal(g); bytes.Contains(out, []byte("ASIAIOSF")) {
		t.Fatalf("leaked: %s", out)
	}
	// A required field holding one fails the load.
	in = `{"format_version":"1.2","resource_changes":[{"address":"aws_s3_bucket_policy.p","type":"aws_s3_bucket_policy","change":{"actions":["create"],"after":{"bucket":"` + asia + `","policy":"{}"}}}]}`
	if _, _, err := ParseTerraformPlan([]byte(in)); !errors.Is(err, errSecretRequired) || strings.Contains(err.Error(), "ASIA") {
		t.Fatalf("err = %v", err)
	}
}

func TestTerraformReplaceActionsAreTreatedAsCreateAndDeletedFoldsAreIgnored(t *testing.T) {
	in := `{"format_version":"1.2","resource_changes":[
	  {"address":"aws_s3_bucket.r1","type":"aws_s3_bucket","change":{"actions":["delete","create"],"after":{"bucket":"b1","region":"eu-north-1"}}},
	  {"address":"aws_s3_bucket.r2","type":"aws_s3_bucket","change":{"actions":["create","delete"],"after":{"bucket":"b2","region":"eu-north-1"}}},
	  {"address":"aws_s3_bucket.del","type":"aws_s3_bucket","change":{"actions":["delete"],"after":null}},
	  {"address":"aws_subnet.s","type":"aws_subnet","change":{"actions":["create"],"after":{"id":"subnet-1","vpc_id":"vpc-1"}}},
	  {"address":"aws_route_table_association.old","type":"aws_route_table_association","change":{"actions":["delete"],"after":{"subnet_id":"subnet-1","route_table_id":"rtb-old"}}}
	]}`
	g, _, err := ParseTerraformPlan([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	byAddr := map[string]graph.Resource{}
	for _, r := range g.Resources {
		byAddr[r.Address] = r
	}
	if byAddr["aws_s3_bucket.r1"].Change != "create" || byAddr["aws_s3_bucket.r2"].Change != "create" {
		t.Fatalf("replace actions must map to create: r1=%q r2=%q", byAddr["aws_s3_bucket.r1"].Change, byAddr["aws_s3_bucket.r2"].Change)
	}
	if byAddr["aws_s3_bucket.del"].Change != "delete" {
		t.Fatalf("pure delete = %q", byAddr["aws_s3_bucket.del"].Change)
	}
	if byAddr["aws_subnet.s"].RouteTable != "" {
		t.Fatalf("deleted association folded into subnet: %+v", byAddr["aws_subnet.s"])
	}
}

func TestTerraformInlineRoutesRolePoliciesAndEndpointFolds(t *testing.T) {
	pol := `{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"s3:GetObject\",\"Resource\":\"*\"}]}`
	in := `{"format_version":"1.2","resource_changes":[
	  {"address":"aws_route_table.pub","type":"aws_route_table","change":{"actions":["create"],"after":{
	    "id":"rtb-pub","vpc_id":"vpc-1",
	    "route":[{"cidr_block":"0.0.0.0/0","gateway_id":"igw-1"}]
	  }}},
	  {"address":"aws_iam_role.app","type":"aws_iam_role","change":{"actions":["create"],"after":{
	    "name":"app","arn":"arn:aws:iam::111111111111:role/app",
	    "inline_policy":[{"name":"read","policy":"` + pol + `"},{"name":null,"policy":null}],
	    "managed_policy_arns":["arn:aws:iam::aws:policy/ReadOnlyAccess"]
	  }}},
	  {"address":"aws_iam_policy_attachment.multi","type":"aws_iam_policy_attachment","change":{"actions":["create"],"after":{
	    "roles":["app","worker"],"policy_arn":"arn:aws:iam::111111111111:policy/p"
	  }}},
	  {"address":"aws_iam_policy_attachment.users_only","type":"aws_iam_policy_attachment","change":{"actions":["create"],"after":{
	    "users":["alice"],"policy_arn":"arn:aws:iam::111111111111:policy/u"
	  }}},
	  {"address":"aws_vpc_endpoint.s3","type":"aws_vpc_endpoint","change":{"actions":["create"],"after":{
	    "id":"vpce-gw","vpc_id":"vpc-1","vpc_endpoint_type":"Gateway","service_name":"com.amazonaws.eu-north-1.s3"
	  }}},
	  {"address":"aws_vpc_endpoint_route_table_association.s3","type":"aws_vpc_endpoint_route_table_association","change":{"actions":["create"],"after":{
	    "vpc_endpoint_id":"vpce-gw","route_table_id":"rtb-priv"
	  }}},
	  {"address":"aws_vpc_endpoint_policy.s3","type":"aws_vpc_endpoint_policy","change":{"actions":["create"],"after":{
	    "vpc_endpoint_id":"vpce-gw","policy":"` + pol + `"
	  }}},
	  {"address":"aws_vpc_endpoint.kms","type":"aws_vpc_endpoint","change":{"actions":["create"],"after":{
	    "id":"vpce-if","vpc_id":"vpc-1","vpc_endpoint_type":"Interface","service_name":"com.amazonaws.eu-north-1.kms"
	  }}},
	  {"address":"aws_vpc_endpoint_security_group_association.kms","type":"aws_vpc_endpoint_security_group_association","change":{"actions":["create"],"after":{
	    "vpc_endpoint_id":"vpce-if","security_group_id":"sg-1"
	  }}}
	]}`
	g, _, err := ParseTerraformPlan([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	var inlineRoutes, inlinePolicies, attaches, synthRoutes int
	var gwEP, ifEP graph.Resource
	for _, r := range g.Resources {
		switch r.Type {
		case graph.TypeRoute:
			if r.Address == "aws_route_table.pub/route[0]" && r.Destination == "0.0.0.0/0" && r.TargetKind == graph.TargetInternetGateway && r.Target == "igw-1" {
				inlineRoutes++
			}
			if r.RouteTable == "rtb-priv" && r.TargetKind == graph.TargetGatewayEndpoint && r.Target == "vpce-gw" {
				synthRoutes++
			}
		case graph.TypeIAMPolicy:
			if r.Address == "aws_iam_role.app/inline_policy[0]" && r.Role == "app" && len(r.Policy) > 0 {
				inlinePolicies++
			}
		case graph.TypeIAMPolicyAttach:
			attaches++
		case graph.TypeVPCGatewayEndpoint:
			gwEP = r
		case graph.TypeVPCInterfaceEndpoint:
			ifEP = r
		}
	}
	if inlineRoutes != 1 || inlinePolicies != 1 || attaches != 3 || synthRoutes != 1 {
		t.Fatalf("inlineRoutes=%d inlinePolicies=%d attaches=%d synthRoutes=%d", inlineRoutes, inlinePolicies, attaches, synthRoutes)
	}
	if len(gwEP.RouteTables) != 1 || gwEP.RouteTables[0] != "rtb-priv" || len(gwEP.Policy) == 0 {
		t.Fatalf("gwEP = %+v", gwEP)
	}
	if len(ifEP.SecurityGroups) != 1 || ifEP.SecurityGroups[0] != "sg-1" {
		t.Fatalf("ifEP = %+v", ifEP)
	}
	if len(g.Skipped) != 1 || g.Skipped[0].Address != "aws_iam_policy_attachment.users_only" {
		t.Fatalf("skipped = %+v", g.Skipped)
	}
}
