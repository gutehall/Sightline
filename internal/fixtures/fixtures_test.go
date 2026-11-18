// Package fixtures checks the checked-in v2 fixtures: that they are what the planning issues say they
// are, in all three input shapes, before any loader or engine reads them.
package fixtures

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/gutehall/Sightline/internal/rules"
)

const root = "../../test/fixtures"

const akia = "AKIA" + "IOSFODNN7EXAMPLE"

func read(t *testing.T, rel string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func jsonOf(t *testing.T, rel string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(read(t, rel), &m); err != nil {
		t.Fatalf("%s: %v", rel, err)
	}
	return m
}

func tfTypes(t *testing.T, rel string) map[string]int {
	t.Helper()
	out := map[string]int{}
	for _, rc := range jsonOf(t, rel)["resource_changes"].([]any) {
		out[rc.(map[string]any)["type"].(string)]++
	}
	return out
}

func cfnTypes(t *testing.T, rel string) map[string]int {
	t.Helper()
	out := map[string]int{}
	for _, r := range jsonOf(t, rel)["Resources"].(map[string]any) {
		out[r.(map[string]any)["Type"].(string)]++
	}
	return out
}

var shapes = []string{"passing", "failing"}

// The three inputs of one shape carry the same services.
var dataTF = []string{"aws_kms_key", "aws_kms_alias", "aws_secretsmanager_secret", "aws_dynamodb_table", "aws_dynamodb_resource_policy", "aws_network_acl"}
var dataCFN = []string{"AWS::KMS::Key", "AWS::KMS::Alias", "AWS::SecretsManager::Secret", "AWS::DynamoDB::Table", "AWS::EC2::NetworkAcl", "AWS::EC2::NetworkAclEntry", "AWS::EC2::SubnetNetworkAclAssociation"}

func TestEveryShapeHasAKeyASecretATableAndAnACLInAllThreeInputs(t *testing.T) {
	for _, shape := range shapes {
		tf := tfTypes(t, "v2/"+shape+"/plan.json")
		for _, typ := range dataTF {
			if tf[typ] == 0 {
				t.Errorf("v2/%s/plan.json has no %s", shape, typ)
			}
		}
		cfn := cfnTypes(t, "v2/cloudformation/"+shape+"/template.json")
		cdk := cfnTypes(t, "v2/cdk/"+shape+"/SightlineV2Stack.template.json")
		for _, typ := range dataCFN {
			if cfn[typ] == 0 {
				t.Errorf("v2 cloudformation %s has no %s", shape, typ)
			}
			if cdk[typ] != cfn[typ] {
				t.Errorf("v2 cdk %s has %d %s, change set template has %d", shape, cdk[typ], typ, cfn[typ])
			}
		}
	}
}

func TestV2ShapesAreSupersetsOfTheV1Shapes(t *testing.T) {
	for _, shape := range shapes {
		v1, v2 := tfTypes(t, shape+"/plan.json"), tfTypes(t, "v2/"+shape+"/plan.json")
		for typ, n := range v1 {
			if v2[typ] < n {
				t.Errorf("%s: v2 lost %s", shape, typ)
			}
		}
	}
	// So a v2 review has an S3 allow and a path to judge.
	for _, shape := range shapes {
		for _, typ := range []string{"aws_s3_bucket", "aws_s3_bucket_policy", "aws_iam_role", "aws_subnet", "aws_route_table"} {
			if tfTypes(t, "v2/"+shape+"/plan.json")[typ] == 0 {
				t.Errorf("v2 %s plan has no %s", shape, typ)
			}
		}
	}
}

func TestThePassingAndFailingShapesDifferWhereTheRulesLook(t *testing.T) {
	pass, fail := string(read(t, "v2/passing/plan.json")), string(read(t, "v2/failing/plan.json"))
	// Failing: another account can Decrypt, anyone can read the secret, another account can read the table.
	for _, want := range []string{"AllowOtherAccountDecrypt", "AnyoneReads", "OtherAccountReads", "aws_secretsmanager_secret_policy"} {
		if !strings.Contains(fail, want) {
			t.Errorf("the failing plan does not contain %s", want)
		}
		if strings.Contains(pass, want) {
			t.Errorf("the passing plan contains %s", want)
		}
	}
	// Passing: the table policy names only the app role; the secret has no resource policy at all.
	if !strings.Contains(pass, "AppReads") || tfTypes(t, "v2/passing/plan.json")["aws_secretsmanager_secret_policy"] != 0 {
		t.Error("the passing plan should give the table a policy for the app role and the secret none")
	}
	for _, shape := range shapes {
		cfn := string(read(t, "v2/cloudformation/"+shape+"/template.json"))
		for _, want := range []string{"AllowOtherAccountDecrypt", "AnyoneReads", "OtherAccountReads"} {
			if strings.Contains(cfn, want) != (shape == "failing") {
				t.Errorf("cloudformation %s: %s present = %v", shape, want, strings.Contains(cfn, want))
			}
		}
	}
}

func TestSecretShapedValuesArePresentInEveryInputSoTheLoaderCanDropThem(t *testing.T) {
	for _, rel := range []string{
		"v2/passing/plan.json", "v2/failing/plan.json",
		"v2/cloudformation/passing/template.json", "v2/cloudformation/failing/template.json",
		"v2/cdk/passing/SightlineV2Stack.template.json", "v2/cdk/failing/SightlineV2Stack.template.json",
	} {
		if n := strings.Count(string(read(t, rel)), akia); n < 3 {
			t.Errorf("%s has %d secret-shaped values, want one per key, secret, and table", rel, n)
		}
	}
	// It is the AWS documentation example key, never a real credential.
	if akia != "AKIAIOSFODNN7EXAMPLE" {
		t.Fatal("use the AWS documentation example key")
	}
}

func TestEveryChangeSetAddsEveryResourceInItsTemplate(t *testing.T) {
	for _, shape := range shapes {
		tpl := jsonOf(t, "v2/cloudformation/"+shape+"/template.json")["Resources"].(map[string]any)
		cs := jsonOf(t, "v2/cloudformation/"+shape+"/changeset.json")["Changes"].([]any)
		if len(cs) != len(tpl) {
			t.Fatalf("%s: %d changes for %d resources", shape, len(cs), len(tpl))
		}
		for _, c := range cs {
			rc := c.(map[string]any)["ResourceChange"].(map[string]any)
			if rc["Action"] != "Add" {
				t.Errorf("%s: %v is %v, want Add", shape, rc["LogicalResourceId"], rc["Action"])
			}
			r, ok := tpl[rc["LogicalResourceId"].(string)].(map[string]any)
			if !ok || r["Type"] != rc["ResourceType"] {
				t.Errorf("%s: change %v does not match the template", shape, rc["LogicalResourceId"])
			}
		}
	}
}

func TestCDKSynthDirectoriesNameTheirTemplate(t *testing.T) {
	for _, shape := range shapes {
		m := jsonOf(t, "v2/cdk/"+shape+"/manifest.json")["artifacts"].(map[string]any)
		stack := m["SightlineV2Stack"].(map[string]any)
		if stack["type"] != "aws:cloudformation:stack" {
			t.Fatalf("%s: %v", shape, stack["type"])
		}
		file := stack["properties"].(map[string]any)["templateFile"].(string)
		if _, err := os.Stat(filepath.Join(root, "v2/cdk", shape, file)); err != nil {
			t.Fatalf("%s: %v", shape, err)
		}
		cdk := cfnTypes(t, "v2/cdk/"+shape+"/SightlineV2Stack.template.json")
		cfn := cfnTypes(t, "v2/cloudformation/"+shape+"/template.json")
		if cdk["AWS::CDK::Metadata"] != 1 {
			t.Errorf("%s: a synth output carries AWS::CDK::Metadata", shape)
		}
		delete(cdk, "AWS::CDK::Metadata")
		if len(cdk) != len(cfn) {
			t.Errorf("%s: cdk and change set templates differ in resource types", shape)
		}
	}
}

func TestACLFixturesAreFullyStatedOrNot(t *testing.T) {
	entries := func(rel, dir string) ([]map[string]any, bool) {
		for _, rc := range jsonOf(t, rel)["resource_changes"].([]any) {
			m := rc.(map[string]any)
			if m["type"] != "aws_network_acl" {
				continue
			}
			after := m["change"].(map[string]any)["after"].(map[string]any)
			l, ok := after[dir].([]any)
			var out []map[string]any
			for _, e := range l {
				out = append(out, e.(map[string]any))
			}
			return out, ok
		}
		t.Fatalf("%s has no network ACL", rel)
		return nil, false
	}
	// A fully stated allow: both directions present.
	in, okIn := entries("v2/acl-allow/plan.json", "ingress")
	out, okOut := entries("v2/acl-allow/plan.json", "egress")
	if !okIn || !okOut || len(in) != 1 || len(out) != 1 {
		t.Fatalf("acl-allow: ingress %v egress %v", in, out)
	}
	// A fully stated deny: a deny with a lower rule number than the allow that would otherwise match.
	out, _ = entries("v2/acl-deny/plan.json", "egress")
	if len(out) != 2 || out[0]["action"] != "deny" || out[1]["action"] != "allow" || out[0]["rule_no"].(float64) >= out[1]["rule_no"].(float64) {
		t.Fatalf("acl-deny egress = %v", out)
	}
	// Not fully stated: the plan states outbound and never mentions inbound.
	if _, ok := entries("v2/acl-partial/plan.json", "ingress"); ok {
		t.Fatal("acl-partial must not state the inbound direction")
	}
	if _, ok := entries("v2/acl-partial/plan.json", "egress"); !ok {
		t.Fatal("acl-partial states outbound")
	}
}

func TestV2RuleFileIsValidAndNamesTheDataActions(t *testing.T) {
	rs, err := rules.Load(filepath.Join(root, "rules", "architect-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	var actions []string
	for _, r := range rs {
		if r.Kind == rules.KindAllowPrincipalOn {
			actions = append(actions, r.Action)
		}
	}
	sort.Strings(actions)
	want := []string{"dynamodb:GetItem", "kms:Decrypt", "s3:GetObject", "secretsmanager:GetSecretValue"}
	if strings.Join(actions, ",") != strings.Join(want, ",") {
		t.Fatalf("actions = %v, want %v", actions, want)
	}
}

func TestV1FixturesAreUntouched(t *testing.T) {
	for _, rel := range []string{"passing/plan.json", "failing/plan.json", "cloudformation/passing/template.json", "cdk/passing/manifest.json", "rules/architect.yaml"} {
		if strings.Contains(string(read(t, rel)), "kms") || strings.Contains(string(read(t, rel)), "network_acl") && !strings.Contains(rel, "nacl") {
			t.Errorf("%s was changed by the v2 fixtures", rel)
		}
	}
}
