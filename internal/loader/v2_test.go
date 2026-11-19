package loader

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/gutehall/Sightline/internal/graph"
)

var v2Opts = CFNOptions{AccountID: "111111111111", Region: "eu-north-1"}

func v2TF(t *testing.T, name string) (*graph.Graph, *Report) {
	t.Helper()
	g, rep, err := LoadTerraformPlan(filepath.Join(fixtures, "v2", name, "plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	return g, rep
}

func v2CFN(t *testing.T, name string) (*graph.Graph, *Report) {
	t.Helper()
	g, rep, err := LoadCloudFormationChangeSet(
		filepath.Join(fixtures, "v2/cloudformation", name, "changeset.json"),
		filepath.Join(fixtures, "v2/cloudformation", name, "template.json"), v2Opts)
	if err != nil {
		t.Fatal(err)
	}
	return g, rep
}

func v2CDK(t *testing.T, name string) (*graph.Graph, *Report) {
	t.Helper()
	g, rep, err := LoadCDKSynth(filepath.Join(fixtures, "v2/cdk", name), CFNOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return g, rep
}

func writeGolden(t *testing.T, name string, g *graph.Graph) {
	t.Helper()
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
}

func TestV2FixturesMatchGoldenGraphs(t *testing.T) {
	for _, name := range []string{"passing", "failing", "acl-allow", "acl-deny", "acl-partial"} {
		t.Run("terraform "+name, func(t *testing.T) { g, _ := v2TF(t, name); writeGolden(t, "v2-"+name, g) })
	}
	for _, name := range []string{"passing", "failing"} {
		t.Run("cloudformation "+name, func(t *testing.T) { g, _ := v2CFN(t, name); writeGolden(t, "v2-cfn-"+name, g) })
		t.Run("cdk "+name, func(t *testing.T) { g, _ := v2CDK(t, name); writeGolden(t, "v2-cdk-"+name, g) })
	}
}

func byType(g *graph.Graph, typ string) []graph.Resource {
	var out []graph.Resource
	for _, r := range g.Resources {
		if r.Type == typ {
			out = append(out, r)
		}
	}
	return out
}

func TestEachInputLoadsKeysSecretsTablesAndACLs(t *testing.T) {
	for name, load := range map[string]func(*testing.T, string) (*graph.Graph, *Report){"terraform": v2TF, "cloudformation": v2CFN, "cdk": v2CDK} {
		for _, shape := range []string{"passing", "failing"} {
			g, _ := load(t, shape)
			for _, typ := range []string{graph.TypeKMSKey, graph.TypeSecret, graph.TypeDynamoDBTable, graph.TypeNetworkACL} {
				if len(byType(g, typ)) != 1 {
					t.Errorf("%s %s: %d %s nodes, want 1", name, shape, len(byType(g, typ)), typ)
				}
			}
			// The alias is folded into the key, not a node and not skipped.
			if k := byType(g, graph.TypeKMSKey)[0]; k.Name != "alias/app-data" {
				t.Errorf("%s %s: key name = %q", name, shape, k.Name)
			}
			if len(g.Skipped) > 1 {
				t.Errorf("%s %s: skipped = %+v", name, shape, g.Skipped)
			}
		}
	}
}

// facts reduces a graph to what the engines read, independent of ids and generated ARNs.
func v2Facts(t *testing.T, g *graph.Graph) []string {
	t.Helper()
	var out []string
	kind := func(arn string) string {
		switch {
		case strings.Contains(arn, ":kms:"):
			return "kms"
		case strings.Contains(arn, ":secretsmanager:"):
			return "secret"
		case strings.Contains(arn, ":dynamodb:"):
			return "table"
		case arn == "*":
			return "*"
		}
		return "other"
	}
	stmts := func(raw graph.RawPolicy) []map[string]any {
		if len(raw) == 0 {
			return nil
		}
		var d struct{ Statement []map[string]any }
		if err := json.Unmarshal(raw, &d); err != nil {
			t.Fatal(err)
		}
		return d.Statement
	}
	flat := func(v any) string {
		switch x := v.(type) {
		case string:
			return x
		case map[string]any:
			return fmt.Sprint(x["AWS"])
		}
		return fmt.Sprint(v)
	}
	for _, r := range g.Resources {
		switch r.Type {
		case graph.TypeKMSKey, graph.TypeSecret, graph.TypeDynamoDBTable:
			label := r.Name
			if r.Type == graph.TypeKMSKey {
				label = "alias:" + r.Name
			}
			out = append(out, r.Type+" "+label+fmt.Sprintf(" policy=%v", len(r.Policy) > 0))
			for _, s := range stmts(r.Policy) {
				out = append(out, fmt.Sprintf("%s-policy %v %s %v %s", r.Type, s["Effect"], flat(s["Principal"]), s["Action"], kind(fmt.Sprint(s["Resource"]))))
			}
		case graph.TypeIAMPolicy:
			for _, s := range stmts(r.Policy) {
				out = append(out, fmt.Sprintf("identity %s %v %v %s", r.Role, s["Effect"], s["Action"], kind(fmt.Sprint(s["Resource"]))))
			}
		case graph.TypeNetworkACL:
			out = append(out, fmt.Sprintf("acl stated=%v subnets=%d entries=%d", r.StatedDirections, len(r.Subnets), len(r.Entries)))
			for _, e := range r.Entries {
				out = append(out, fmt.Sprintf("acl-entry %s %d %s %s %s %v-%v partial=%v", e.Direction, *e.RuleNumber, e.Action, e.Protocol, e.CIDRBlock, *e.FromPort, *e.ToPort, e.Partial))
			}
		}
	}
	sort.Strings(out)
	return out
}

func TestTheThreeInputsGiveTheSameGraphFacts(t *testing.T) {
	for _, shape := range []string{"passing", "failing"} {
		tf, _ := v2TF(t, shape)
		cfn, _ := v2CFN(t, shape)
		cdk, _ := v2CDK(t, shape)
		want := v2Facts(t, tf)
		for name, g := range map[string]*graph.Graph{"cloudformation": cfn, "cdk": cdk} {
			if got := v2Facts(t, g); !reflect.DeepEqual(got, want) {
				t.Errorf("%s %s:\n%s\nwant (terraform):\n%s", name, shape, strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
		}
	}
}

func TestPassingAndFailingDifferWhereTheRulesLook(t *testing.T) {
	pass, _ := v2TF(t, "passing")
	fail, _ := v2TF(t, "failing")
	if p := byType(pass, graph.TypeSecret)[0]; len(p.Policy) != 0 {
		t.Fatal("the passing secret has no resource policy")
	}
	if f := byType(fail, graph.TypeSecret)[0]; !strings.Contains(string(f.Policy), "AnyoneReads") {
		t.Fatalf("the failing secret policy was not folded in: %s", f.Policy)
	}
	if f := byType(fail, graph.TypeKMSKey)[0]; !strings.Contains(string(f.Policy), "222222222222") {
		t.Fatalf("%s", f.Policy)
	}
	if p := byType(pass, graph.TypeDynamoDBTable)[0]; !strings.Contains(string(p.Policy), "AppReads") {
		t.Fatalf("the table policy resource was not folded in: %s", p.Policy)
	}
}

func TestSecretShapedValuesAreDroppedLikeInV1(t *testing.T) {
	for name, load := range map[string]func(*testing.T, string) (*graph.Graph, *Report){"terraform": v2TF, "cloudformation": v2CFN, "cdk": v2CDK} {
		g, rep := load(t, "failing")
		if len(rep.Dropped) != 3 {
			t.Errorf("%s: dropped = %+v, want the tag on the key, the secret, and the table", name, rep.Dropped)
		}
		b, _ := json.Marshal(struct {
			G *graph.Graph
			R *Report
		}{g, rep})
		if bytes.Contains(b, []byte("AKIA")) {
			t.Errorf("%s: a secret-shaped value reached the graph or the report", name)
		}
	}
}

func TestANewStackTemplateIsStillAllCreates(t *testing.T) {
	g, _, err := LoadCloudFormationTemplate(filepath.Join(fixtures, "v2/cloudformation/passing/template.json"), v2Opts)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range g.Resources {
		if r.Change != "create" {
			t.Fatalf("%s change = %q", r.Address, r.Change)
		}
	}
	if len(byType(g, graph.TypeKMSKey)) != 1 {
		t.Fatal("the new-stack template did not load its key")
	}
}

func TestTypesOutsideV1AndV2AreSkippedAndNamed(t *testing.T) {
	g, _, err := ParseTerraformPlan([]byte(`{"format_version":"1.2","resource_changes":[
	 {"address":"aws_rds_cluster.c","type":"aws_rds_cluster","change":{"actions":["create"],"after":{}}},
	 {"address":"aws_kms_grant.g","type":"aws_kms_grant","change":{"actions":["create"],"after":{}}},
	 {"address":"aws_default_network_acl.d","type":"aws_default_network_acl","change":{"actions":["create"],"after":{}}},
	 {"address":"aws_dynamodb_table.t","type":"aws_dynamodb_table","change":{"actions":["create"],"after":{"name":"t"}}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, s := range g.Skipped {
		got = append(got, s.Type)
	}
	sort.Strings(got)
	if want := []string{"aws_default_network_acl", "aws_kms_grant", "aws_rds_cluster"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("skipped = %v, want %v", got, want)
	}
	if len(byType(g, graph.TypeDynamoDBTable)) != 1 {
		t.Fatal("the table is not a node")
	}
	c, _, err := ParseCloudFormationTemplate([]byte(`{"Resources":{
	 "G":{"Type":"AWS::KMS::ReplicaKey","Properties":{}},
	 "R":{"Type":"AWS::RDS::DBCluster","Properties":{}},
	 "S":{"Type":"AWS::SecretsManager::RotationSchedule","Properties":{}}}}`), CFNOptions{}, "cloudformation")
	if err != nil || len(c.Resources) != 0 || len(c.Skipped) != 3 {
		t.Fatalf("g=%+v err=%v", c, err)
	}
}

// ---- policy folding ----

func TestSeparatePolicyResourcesAreFoldedIntoTheirResource(t *testing.T) {
	g, _, err := ParseTerraformPlan([]byte(`{"format_version":"1.2","resource_changes":[
	 {"address":"aws_kms_key.k","type":"aws_kms_key","change":{"actions":["create"],"after":{"key_id":"kid","arn":"arn:aws:kms:eu-north-1:1:key/kid"}}},
	 {"address":"aws_kms_alias.b","type":"aws_kms_alias","change":{"actions":["create"],"after":{"name":"alias/b","target_key_id":"kid"}}},
	 {"address":"aws_kms_alias.a","type":"aws_kms_alias","change":{"actions":["create"],"after":{"name":"alias/a","target_key_id":"kid"}}},
	 {"address":"aws_kms_key_policy.p","type":"aws_kms_key_policy","change":{"actions":["create"],"after":{"key_id":"kid","policy":"{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"kms:*\",\"Resource\":\"*\"}]}"}}},
	 {"address":"aws_secretsmanager_secret.s","type":"aws_secretsmanager_secret","change":{"actions":["create"],"after":{"name":"s1"}}},
	 {"address":"aws_secretsmanager_secret_policy.p","type":"aws_secretsmanager_secret_policy","change":{"actions":["create"],"after":{"secret_arn":"s1","policy":"{\"Statement\":[{\"Effect\":\"Deny\",\"Action\":\"*\",\"Resource\":\"*\"}]}"}}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	k := byType(g, graph.TypeKMSKey)[0]
	if k.Name != "alias/a" || len(k.Policy) == 0 {
		t.Fatalf("key = %+v", k)
	}
	// The policy resources and aliases are folded: no nodes, nothing skipped.
	if len(g.Resources) != 2 || len(g.Skipped) != 0 {
		t.Fatalf("resources = %d skipped = %+v", len(g.Resources), g.Skipped)
	}
	// A secret policy matched by name when the ARN is not in the plan.
	if s := byType(g, graph.TypeSecret)[0]; len(s.Policy) == 0 {
		t.Fatalf("secret = %+v", s)
	}
}

func TestAPolicyThatIsNotJSONIsAnInvalidPlan(t *testing.T) {
	for _, typ := range []string{"aws_kms_key", "aws_secretsmanager_secret"} {
		in := `{"format_version":"1.2","resource_changes":[{"address":"x","type":"` + typ + `","change":{"actions":["create"],"after":{"policy":"{nope"}}}]}`
		if _, _, err := ParseTerraformPlan([]byte(in)); !errors.Is(err, ErrInvalidPlan) {
			t.Errorf("%s: err = %v", typ, err)
		}
	}
	in := `{"format_version":"1.2","resource_changes":[{"address":"x","type":"aws_dynamodb_resource_policy","change":{"actions":["create"],"after":{"resource_arn":"a","policy":"{nope"}}}]}`
	if _, _, err := ParseTerraformPlan([]byte(in)); !errors.Is(err, ErrInvalidPlan) {
		t.Errorf("err = %v", err)
	}
}

// ---- network ACLs ----

func TestACLFixturesLoadAsStatedOrNot(t *testing.T) {
	acl := func(name string) graph.Resource {
		g, _ := v2TF(t, name)
		return byType(g, graph.TypeNetworkACL)[0]
	}
	if a := acl("acl-allow"); !reflect.DeepEqual(a.StatedDirections, []string{"egress", "ingress"}) || len(a.Entries) != 2 || a.Subnets[0] != "subnet-private" {
		t.Fatalf("%+v", a)
	}
	for _, e := range acl("acl-allow").Entries {
		if e.Partial {
			t.Fatalf("a fully stated entry is partial: %+v", e)
		}
	}
	d := acl("acl-deny")
	var eg []graph.ACLEntry
	for _, e := range d.Entries {
		if e.Direction == "egress" {
			eg = append(eg, e)
		}
	}
	if len(eg) != 2 || eg[0].Action != "deny" || *eg[0].RuleNumber != 90 || eg[1].Action != "allow" || *eg[1].RuleNumber != 100 {
		t.Fatalf("egress entries are not in rule number order: %+v", eg)
	}
	if p := acl("acl-partial"); !reflect.DeepEqual(p.StatedDirections, []string{"egress"}) {
		t.Fatalf("stated = %v, want outbound only", p.StatedDirections)
	}
}

func TestACLInlineAndSeparateRulesAndAssociations(t *testing.T) {
	g, _, err := ParseTerraformPlan([]byte(`{"format_version":"1.2","resource_changes":[
	 {"address":"aws_network_acl.a","type":"aws_network_acl","change":{"actions":["create"],"after":{"id":"acl-1","vpc_id":"v","egress":[]}}},
	 {"address":"aws_network_acl_association.x","type":"aws_network_acl_association","change":{"actions":["create"],"after":{"network_acl_id":"acl-1","subnet_id":"subnet-a"}}},
	 {"address":"aws_network_acl_rule.r","type":"aws_network_acl_rule","change":{"actions":["create"],"after":{"network_acl_id":"acl-1","rule_number":100,"egress":false,"protocol":"6","rule_action":"allow","cidr_block":"0.0.0.0/0","from_port":1024,"to_port":65535}}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	a := byType(g, graph.TypeNetworkACL)[0]
	// Outbound is a stated empty list; inbound comes from the separate rule.
	if !reflect.DeepEqual(a.StatedDirections, []string{"egress", "ingress"}) || !reflect.DeepEqual(a.Subnets, []string{"subnet-a"}) {
		t.Fatalf("%+v", a)
	}
	if len(a.Entries) != 1 || a.Entries[0].Protocol != "tcp" || a.Entries[0].Partial {
		t.Fatalf("entries = %+v", a.Entries)
	}
	if len(g.Resources) != 1 || len(g.Skipped) != 0 {
		t.Fatalf("resources=%d skipped=%+v", len(g.Resources), g.Skipped)
	}
}

func TestAnEntryThePlanDoesNotFullyStateIsPartial(t *testing.T) {
	one := func(entry string) graph.ACLEntry {
		g, _, err := ParseTerraformPlan([]byte(`{"format_version":"1.2","resource_changes":[
		 {"address":"aws_network_acl.a","type":"aws_network_acl","change":{"actions":["create"],"after":{"id":"acl-1","egress":[` + entry + `]}}}]}`))
		if err != nil {
			t.Fatal(err)
		}
		return byType(g, graph.TypeNetworkACL)[0].Entries[0]
	}
	full := `"rule_no":100,"action":"allow","protocol":"tcp","cidr_block":"0.0.0.0/0","from_port":443,"to_port":443`
	if one("{" + full + "}").Partial {
		t.Fatal("a full entry is partial")
	}
	for name, entry := range map[string]string{
		"no rule number": `"action":"allow","protocol":"tcp","cidr_block":"0.0.0.0/0","from_port":443,"to_port":443`,
		"no action":      `"rule_no":100,"protocol":"tcp","cidr_block":"0.0.0.0/0","from_port":443,"to_port":443`,
		"no protocol":    `"rule_no":100,"action":"allow","cidr_block":"0.0.0.0/0","from_port":443,"to_port":443`,
		"no cidr":        `"rule_no":100,"action":"allow","protocol":"tcp","from_port":443,"to_port":443`,
		"tcp, no ports":  `"rule_no":100,"action":"allow","protocol":"tcp","cidr_block":"0.0.0.0/0"`,
		"tcp, one port":  `"rule_no":100,"action":"allow","protocol":"tcp","cidr_block":"0.0.0.0/0","from_port":443`,
		"odd action":     `"rule_no":100,"action":"reject","protocol":"tcp","cidr_block":"0.0.0.0/0","from_port":443,"to_port":443`,
	} {
		if !one("{" + entry + "}").Partial {
			t.Errorf("%s: not partial", name)
		}
	}
	// An all-protocol entry needs no ports.
	if one(`{"rule_no":100,"action":"allow","protocol":"-1","cidr_block":"0.0.0.0/0"}`).Partial {
		t.Error("an all-protocol entry without ports is complete")
	}
}

func TestProtocolsHaveOneSpelling(t *testing.T) {
	for in, want := range map[string]string{"6": "tcp", "TCP": "tcp", "tcp": "tcp", "17": "udp", "1": "icmp", "-1": "-1", "all": "-1", "58": "icmpv6", "47": "47"} {
		if got := graph.CanonProtocol(in); got != want {
			t.Errorf("%q = %q, want %q", in, got, want)
		}
	}
}

// ---- CloudFormation specifics ----

func TestCloudFormationRefsAndGetAttForTheDataPlane(t *testing.T) {
	tpl := `{"Resources":{
	 "K":{"Type":"AWS::KMS::Key","Properties":{"KeyPolicy":{"Statement":[{"Effect":"Allow","Principal":{"AWS":{"Fn::Sub":"arn:aws:iam::${AWS::AccountId}:root"}},"Action":"kms:*","Resource":"*"}]}}},
	 "A":{"Type":"AWS::KMS::Alias","Properties":{"AliasName":"alias/k","TargetKeyId":{"Ref":"K"}}},
	 "S":{"Type":"AWS::SecretsManager::Secret","Properties":{"Name":"app/db"}},
	 "SP":{"Type":"AWS::SecretsManager::ResourcePolicy","Properties":{"SecretId":{"Ref":"S"},"ResourcePolicy":{"Statement":[{"Effect":"Deny","Principal":"*","Action":"*","Resource":"*"}]}}},
	 "T":{"Type":"AWS::DynamoDB::Table","Properties":{"TableName":"orders"}},
	 "P":{"Type":"AWS::IAM::ManagedPolicy","Properties":{"ManagedPolicyName":"p","Roles":["r"],"PolicyDocument":{"Statement":[
	    {"Effect":"Allow","Action":"kms:Decrypt","Resource":{"Fn::GetAtt":["K","Arn"]}},
	    {"Effect":"Allow","Action":"secretsmanager:GetSecretValue","Resource":{"Ref":"S"}},
	    {"Effect":"Allow","Action":"dynamodb:GetItem","Resource":[{"Fn::GetAtt":["T","Arn"]},{"Fn::Sub":"${T.Arn}/index/*"}]}]}}}}}`
	g, _, err := ParseCloudFormationTemplate([]byte(tpl), v2Opts, "cloudformation")
	if err != nil {
		t.Fatal(err)
	}
	key, sec, tbl := byType(g, graph.TypeKMSKey)[0], byType(g, graph.TypeSecret)[0], byType(g, graph.TypeDynamoDBTable)[0]
	if key.Name != "alias/k" || key.ARN != "arn:aws:kms:eu-north-1:111111111111:key/K" || sec.ARN != "arn:aws:secretsmanager:eu-north-1:111111111111:secret:app/db-RANDOM" ||
		tbl.ARN != "arn:aws:dynamodb:eu-north-1:111111111111:table/orders" || len(sec.Policy) == 0 {
		t.Fatalf("key=%+v\nsecret=%+v\ntable=%+v", key, sec, tbl)
	}
	var pol struct{ Statement []struct{ Resource any } }
	if err := json.Unmarshal(byType(g, graph.TypeIAMPolicy)[0].Policy, &pol); err != nil {
		t.Fatal(err)
	}
	if pol.Statement[0].Resource != key.ARN || pol.Statement[1].Resource != sec.ARN {
		t.Fatalf("resolved policy resources = %v, %v", pol.Statement[0].Resource, pol.Statement[1].Resource)
	}
	if got := fmt.Sprint(pol.Statement[2].Resource); got != "["+tbl.ARN+" "+tbl.ARN+"/index/*]" {
		t.Fatalf("table resources = %s", got)
	}
	// Without an account or region the ARNs keep their placeholders, so an engine reads them as unknown.
	g2, _, _ := ParseCloudFormationTemplate([]byte(tpl), CFNOptions{}, "cloudformation")
	if k := byType(g2, graph.TypeKMSKey)[0]; !strings.Contains(k.ARN, "${AWS::Region}") || !strings.Contains(k.ARN, "${AWS::AccountId}") {
		t.Fatalf("%s", k.ARN)
	}
}

func TestCloudFormationNetworkACLEntriesUseOneProtocolSpellingAndFoldInOnce(t *testing.T) {
	g, _ := v2CFN(t, "passing")
	a := byType(g, graph.TypeNetworkACL)[0]
	if len(a.Entries) != 2 || a.Entries[0].Protocol != "tcp" || a.Entries[1].Protocol != "tcp" || len(a.Subnets) != 1 {
		t.Fatalf("%+v", a)
	}
	if !reflect.DeepEqual(a.StatedDirections, []string{"egress", "ingress"}) {
		t.Fatalf("stated = %v", a.StatedDirections)
	}
}

func TestV2ExistingV1GoldensAreUnchanged(t *testing.T) {
	// The v1 graph goldens are compared by TestFixturesMatchGoldenGraphs and the CloudFormation
	// and CDK equivalents; this documents that the v2 loaders add nodes and change none of theirs.
	for _, name := range []string{"passing", "failing"} {
		g, _, err := LoadTerraformPlan(filepath.Join(fixtures, name, "plan.json"))
		if err != nil {
			t.Fatal(err)
		}
		for _, typ := range []string{graph.TypeKMSKey, graph.TypeSecret, graph.TypeDynamoDBTable, graph.TypeNetworkACL} {
			if len(byType(g, typ)) != 0 {
				t.Errorf("%s has a %s", name, typ)
			}
		}
	}
}

func TestAPrefixListCarriesTheCIDRsThePlanStates(t *testing.T) {
	in := `{"format_version":"1.2","resource_changes":[
	  {"address":"aws_ec2_managed_prefix_list.inline","type":"aws_ec2_managed_prefix_list","change":{"actions":["create"],"after":{"id":"pl-0a","name":"inline","entry":[{"cidr":"10.1.0.0/16","description":"a"},{"cidr":"10.2.0.0/16","description":"b"}]}}},
	  {"address":"aws_ec2_managed_prefix_list.separate","type":"aws_ec2_managed_prefix_list","change":{"actions":["create"],"after":{"id":"pl-0b","name":"separate","entry":[]}}},
	  {"address":"aws_ec2_managed_prefix_list_entry.one","type":"aws_ec2_managed_prefix_list_entry","change":{"actions":["create"],"after":{"prefix_list_id":"pl-0b","cidr":"192.168.5.0/24"}}},
	  {"address":"aws_ec2_managed_prefix_list.unstated","type":"aws_ec2_managed_prefix_list","change":{"actions":["create"],"after":{"name":"unstated"}}}]}`
	g, _, err := ParseTerraformPlan([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][]string{}
	for _, r := range byType(g, graph.TypePrefixList) {
		got[r.Address] = r.CIDRs
	}
	want := map[string][]string{
		"aws_ec2_managed_prefix_list.inline":   {"10.1.0.0/16", "10.2.0.0/16"},
		"aws_ec2_managed_prefix_list.separate": {"192.168.5.0/24"},
		"aws_ec2_managed_prefix_list.unstated": nil,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if len(g.Skipped) != 0 {
		t.Fatalf("skipped = %+v", g.Skipped)
	}
}

func TestACloudFormationPrefixListCarriesItsEntries(t *testing.T) {
	tpl := `{"Resources":{"Corp":{"Type":"AWS::EC2::PrefixList","Properties":{"PrefixListName":"corp","AddressFamily":"IPv4","MaxEntries":5,"Entries":[{"Cidr":"10.9.0.0/16"},{"Cidr":"10.8.0.0/16"}]}},
	  "Rule":{"Type":"AWS::EC2::SecurityGroupIngress","Properties":{"GroupId":"sg-1","IpProtocol":"tcp","FromPort":443,"ToPort":443,"SourcePrefixListId":{"Ref":"Corp"}}}}}`
	g, _, err := ParseCloudFormationTemplate([]byte(tpl), CFNOptions{}, "cloudformation")
	if err != nil {
		t.Fatal(err)
	}
	pls := byType(g, graph.TypePrefixList)
	if len(pls) != 1 || pls[0].ID != "Corp" || !reflect.DeepEqual(pls[0].CIDRs, []string{"10.8.0.0/16", "10.9.0.0/16"}) {
		t.Fatalf("prefix lists = %+v", pls)
	}
	rules := byType(g, graph.TypeSecurityGroupRule)
	if len(rules) != 1 || !reflect.DeepEqual(rules[0].Rule.PrefixLists, []string{"Corp"}) {
		t.Fatalf("rule = %+v", rules)
	}
}
