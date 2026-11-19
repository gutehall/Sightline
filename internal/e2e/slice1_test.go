package e2e

// The gate for the "fewer false unknowns" slice: a fact the plan states is no longer an unknown
// failure, and the v1 and v2 verdicts stay put. Each case builds a plan from a checked-in fixture,
// runs the real binary with a clean environment, and reads the verdict.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type verdictFinding struct {
	ID       string   `json:"id"`
	Kind     string   `json:"kind"`
	Subject  string   `json:"subject"`
	RuleID   string   `json:"rule_id"`
	Result   string   `json:"result"`
	Evidence []string `json:"evidence"`
}

func findings(t *testing.T, r result) []verdictFinding {
	t.Helper()
	var v struct{ Findings []verdictFinding }
	if err := json.Unmarshal([]byte(r.stdout), &v); err != nil {
		t.Fatalf("stdout is not a verdict: %v\n%s", err, r.stdout)
	}
	return v.Findings
}

func findingFor(t *testing.T, fs []verdictFinding, id string) verdictFinding {
	t.Helper()
	for _, f := range fs {
		if f.ID == id {
			return f
		}
	}
	t.Fatalf("no finding %s", id)
	return verdictFinding{}
}

// plan is a Terraform plan read from a fixture, ready to change.
type plan struct {
	doc     map[string]any
	changes []any
}

func loadPlan(t *testing.T, name string) *plan {
	t.Helper()
	raw, err := os.ReadFile(fx(name, "plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	p := &plan{}
	if err := json.Unmarshal(raw, &p.doc); err != nil {
		t.Fatal(err)
	}
	p.changes = p.doc["resource_changes"].([]any)
	return p
}

// after is the planned attributes of one resource.
func (p *plan) after(t *testing.T, address string) map[string]any {
	t.Helper()
	for _, c := range p.changes {
		rc := c.(map[string]any)
		if rc["address"] == address {
			return rc["change"].(map[string]any)["after"].(map[string]any)
		}
	}
	t.Fatalf("no resource %s", address)
	return nil
}

func (p *plan) change(t *testing.T, address string) map[string]any {
	t.Helper()
	for _, c := range p.changes {
		rc := c.(map[string]any)
		if rc["address"] == address {
			return rc["change"].(map[string]any)
		}
	}
	t.Fatalf("no resource %s", address)
	return nil
}

func (p *plan) add(address, typ string, after map[string]any) {
	p.changes = append(p.changes, map[string]any{
		"address": address, "type": typ, "mode": "managed",
		"change": map[string]any{"actions": []any{"create"}, "after": after},
	})
	p.doc["resource_changes"] = p.changes
}

func (p *plan) write(t *testing.T) string {
	t.Helper()
	raw, err := json.Marshal(p.doc)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "plan.json")
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// setPolicy replaces a resource's policy document, which Terraform plans carry as a JSON string.
func (p *plan) setPolicy(t *testing.T, address string, doc any) {
	t.Helper()
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	p.after(t, address)["policy"] = string(raw)
}

func statement(effect string, rest map[string]any) map[string]any {
	s := map[string]any{"Effect": effect}
	for k, v := range rest {
		s[k] = v
	}
	return s
}

func TestAConditionTheGraphCanDecideDoesNotFailTheRuleAsUnknown(t *testing.T) {
	// allow_principal_action fails when a principal outside the allowed pattern is allowed, or may be.
	rules := filepath.Join(t.TempDir(), "rules.json")
	if err := os.WriteFile(rules, []byte(`{"version":1,"rules":[{"id":"app-reads","kind":"allow_principal_action","principal":"arn:aws:iam::111111111111:role/app","action":"s3:GetObject","bucket":"sightline-data"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	const outsider = "arn:aws:iam::222222222222:role/partner"
	objects := "arn:aws:s3:::sightline-data/*"
	appRead := statement("Allow", map[string]any{"Sid": "AllowApp", "Principal": map[string]any{"AWS": "arn:aws:iam::111111111111:role/app"}, "Action": "s3:GetObject", "Resource": objects})
	partner := func(effect string, cond map[string]any) map[string]any {
		s := statement(effect, map[string]any{"Sid": effect + "Partner", "Principal": map[string]any{"AWS": outsider}, "Action": "s3:GetObject", "Resource": objects})
		if cond != nil {
			s["Condition"] = cond
		}
		return s
	}
	acct := func(op, id string) map[string]any {
		return map[string]any{op: map[string]any{"aws:PrincipalAccount": id}}
	}
	run := func(stmts ...any) result {
		p := loadPlan(t, "passing")
		p.setPolicy(t, "aws_s3_bucket_policy.data", map[string]any{"Version": "2012-10-17", "Statement": append([]any{appRead}, stmts...)})
		return sightline(t, "review", p.write(t), "--rules", rules)
	}
	// The partner's Allow is for a different account than the one the request comes from: it does not apply.
	if r := run(partner("Allow", acct("StringEquals", "999999999999"))); r.code != 0 {
		t.Fatalf("an Allow whose condition is false: exit %d\n%s", r.code, r.stderr)
	}
	// A proved Allow for the partner is a principal outside the pattern with access.
	if r := run(partner("Allow", acct("StringEquals", "222222222222"))); r.code != 1 {
		t.Fatalf("an Allow whose condition is true: exit %d\n%s", r.code, r.stderr)
	}
	// A proved Deny still wins over a proved Allow.
	if r := run(partner("Allow", acct("StringEquals", "222222222222")), partner("Deny", acct("StringNotEquals", "999999999999"))); r.code != 0 {
		t.Fatalf("a proved Deny: exit %d\n%s", r.code, r.stderr)
	}
	// A key outside the closed set is not decided: the result is unknown, and unknown fails the rule.
	r := run(partner("Allow", map[string]any{"StringEquals": map[string]any{"aws:PrincipalOrgID": "o-1234567890"}}))
	if r.code != 1 {
		t.Fatalf("an undecided condition: exit %d\n%s", r.code, r.stderr)
	}
	for _, f := range findings(t, r) {
		if f.Kind == "identity" && f.Subject == outsider && f.Result == "allow" {
			t.Fatalf("an undecided Allow was stored as allow: %+v", f)
		}
	}
}

func TestAnACLOnASubnetThePathDoesNotEnterDoesNotTurnATransitGatewayPathUnknown(t *testing.T) {
	acl := func(p *plan, name string, subnetIDs []any, entries bool) {
		after := map[string]any{"id": "acl-" + name, "vpc_id": "vpc-x", "subnet_ids": subnetIDs, "ingress": []any{}, "egress": []any{}}
		if entries {
			after["ingress"] = []any{map[string]any{"rule_no": 100, "action": "allow", "protocol": "tcp", "cidr_block": "0.0.0.0/0", "from_port": 1024, "to_port": 65535}}
			after["egress"] = []any{map[string]any{"rule_no": 100, "action": "allow", "protocol": "tcp", "cidr_block": "0.0.0.0/0", "from_port": 443, "to_port": 443}}
		}
		p.add("aws_network_acl."+name, "aws_network_acl", after)
	}
	build := func(crossed bool) *plan {
		p := loadPlan(t, "tgw-egress")
		if crossed {
			acl(p, "app", []any{"subnet-app"}, true)
			acl(p, "egress_attach", []any{"subnet-egress-attach"}, true)
			acl(p, "egress_public", []any{"subnet-egress-public"}, true)
		}
		p.add("aws_subnet.unrelated", "aws_subnet", map[string]any{"id": "subnet-unrelated", "vpc_id": "vpc-spoke", "cidr_block": "10.1.9.0/24", "availability_zone": "eu-north-1a"})
		acl(p, "unrelated", []any{"subnet-unrelated"}, false) // denies everything, on a subnet no path enters
		return p
	}
	const id = "path:aws_subnet.app:reach-s3:s3"
	r := sightline(t, "review", build(true).write(t), "--rules", rulesFile)
	f := findingFor(t, findings(t, r), id)
	if f.Result != "reachable" || strings.Contains(strings.Join(f.Evidence, " "), "unrelated") {
		t.Fatalf("an ACL on an unrelated subnet changed the result: %+v", f)
	}
	// Without ACLs on the subnets the path crosses, the ACL the plan has is not enough: unknown, never reachable.
	r = sightline(t, "review", build(false).write(t), "--rules", rulesFile)
	if f := findingFor(t, findings(t, r), id); f.Result != "unknown" {
		t.Fatalf("crossed subnets without an ACL: %+v", f)
	}
}

func TestACustomGatewayEndpointPolicyIsAllowedDeniedOrLeftUnknownByThePolicyEngine(t *testing.T) {
	all := []string{"s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:ListBucket"}
	cases := map[string]struct {
		doc  map[string]any
		want string
	}{
		"allow by a condition the endpoint proves": {map[string]any{"Statement": []any{statement("Allow", map[string]any{
			"Principal": "*", "Action": "s3:*", "Resource": "*", "Condition": map[string]any{"StringEquals": map[string]any{"aws:SourceVpce": "vpce-s3"}}})}}, "reachable"},
		"deny of every S3 action": {map[string]any{"Statement": []any{
			statement("Allow", map[string]any{"Principal": "*", "Action": "*", "Resource": "*"}),
			statement("Deny", map[string]any{"Principal": "*", "Action": all, "Resource": "*"})}}, "unreachable"},
		"allow that covers one action": {map[string]any{"Statement": []any{statement("Allow", map[string]any{
			"Principal": "*", "Action": "s3:GetObject", "Resource": "*"})}}, "unknown"},
		"condition the evaluator cannot decide": {map[string]any{"Statement": []any{statement("Allow", map[string]any{
			"Principal": "*", "Action": "s3:*", "Resource": "*", "Condition": map[string]any{"StringEquals": map[string]any{"aws:PrincipalOrgID": "o-1234567890"}}})}}, "unknown"},
	}
	for name, c := range cases {
		p := loadPlan(t, "passing")
		p.setPolicy(t, "aws_vpc_endpoint.s3", c.doc)
		r := sightline(t, "review", p.write(t), "--rules", rulesFile)
		if f := findingFor(t, findings(t, r), "path:aws_subnet.private:reach-s3:s3"); f.Result != c.want {
			t.Errorf("%s: %+v, want %s", name, f, c.want)
		}
	}
}

func TestATerraformSensitiveValueAndATemporaryKeyIdAreAbsentFromTheGraphAndTheVerdict(t *testing.T) {
	const temp = "ASIAIOSFODNN7EXAMPLE"
	const sensitive = "hunter2-sensitive-value"
	p := loadPlan(t, "passing")
	p.after(t, "aws_s3_bucket.data")["tags"] = map[string]any{"Owner": temp, "Token": sensitive, "Team": "platform"}
	p.change(t, "aws_s3_bucket.data")["after_sensitive"] = map[string]any{"tags": map[string]any{"Token": true}}
	r := sightline(t, "review", p.write(t), "--rules", rulesFile)
	if r.code != 0 {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	for _, v := range []string{temp, sensitive} {
		if strings.Contains(r.stdout, v) || strings.Contains(r.stderr, v) {
			t.Fatalf("%q reached the verdict or stderr:\n%s\n%s", v, r.stdout, r.stderr)
		}
	}
	if !strings.Contains(r.stderr, "dropped 2 secret-shaped value(s)") {
		t.Fatalf("the drop is not reported:\n%s", r.stderr)
	}
}

func TestAPlanWhoseRequiredFieldWasSensitiveExitsTwo(t *testing.T) {
	p := loadPlan(t, "passing")
	p.change(t, "aws_s3_bucket_policy.data")["after_sensitive"] = map[string]any{"policy": true}
	r := sightline(t, "review", p.write(t), "--rules", rulesFile)
	if r.code != 2 || strings.Contains(r.stderr+r.stdout, "AllowApp") {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
}

func TestARuleCanRequireAPathToAServiceAndAnUnprovedOneFailsTheCheck(t *testing.T) {
	rules := filepath.Join(t.TempDir(), "rules.json")
	doc := `{"version":1,"rules":[
	  {"id":"s3-path","kind":"require_path","service":"s3","subnet":"aws_subnet.private"},
	  {"id":"kms-path","kind":"require_path","service":"kms","subnet":"aws_subnet.private"}]}`
	if err := os.WriteFile(rules, []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	// The v2 passing fixture has an S3 gateway endpoint and no KMS endpoint, so only the S3 path is proved.
	r := sightline(t, "review", fx("v2", "passing", "plan.json"), "--rules", rules)
	if r.code != 1 || strings.Join(failedRules(t, r), ",") != "kms-path" {
		t.Fatalf("exit %d, failed %v\n%s", r.code, failedRules(t, r), r.stderr)
	}
	for _, f := range findings(t, r) {
		if f.Kind == "path" && strings.Contains(f.ID, "reach-kms") && f.Result != "unreachable" {
			t.Fatalf("%+v", f)
		}
	}
}
