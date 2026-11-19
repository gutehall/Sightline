package cli

import (
	"context"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gutehall/Sightline/internal/graph"
	"github.com/gutehall/Sightline/internal/live"
	"github.com/gutehall/Sightline/internal/verdict"
)

var update = flag.Bool("update", false, "rewrite golden verdicts")

const (
	fixtures = "../../test/fixtures"
	golden   = "../../test/golden"
)

func fx(parts ...string) string { return filepath.Join(append([]string{fixtures}, parts...)...) }

// review runs the command. Unless the test passes its own --rules, an empty rule list is added,
// because a rule file is required.
func review(t *testing.T, args ...string) (int, verdict.Verdict, string, string) {
	t.Helper()
	hasRules := false
	for _, a := range args {
		hasRules = hasRules || a == "--rules"
	}
	if !hasRules {
		args = append(append([]string{}, args...), "--rules", fx("rules", "empty.json"))
	}
	code, out, errout := run(append([]string{"review"}, args...)...)
	var v verdict.Verdict
	if out != "" {
		if err := json.Unmarshal([]byte(out), &v); err != nil {
			t.Fatalf("stdout is not a verdict: %v\n%s", err, out)
		}
	}
	return code, v, out, errout
}

func pick(t *testing.T, v verdict.Verdict, kind, subject, action string) verdict.Finding {
	t.Helper()
	for _, f := range v.Findings {
		if f.Kind == kind && f.Subject == subject && f.Action == action {
			return f
		}
	}
	t.Fatalf("no %s finding for %s %s in %+v", kind, subject, action, v.Findings)
	return verdict.Finding{}
}

const appARN = "arn:aws:iam::111111111111:role/app"

func TestPassingFixturePrintsAnAllowAndAReachablePath(t *testing.T) {
	code, v, _, _ := review(t, fx("passing", "plan.json"))
	if code != ExitOK {
		t.Fatalf("exit %d", code)
	}
	if f := pick(t, v, "identity", appARN, "s3:GetObject"); f.Result != verdict.Allow {
		t.Fatalf("%+v", f)
	}
	if f := pick(t, v, "path", "aws_subnet.private", "reach-s3"); f.Result != verdict.Reachable {
		t.Fatalf("%+v", f)
	}
	if v.Version != verdict.Version {
		t.Fatalf("version = %d", v.Version)
	}
}

func TestFindingsFollowTheVerdictOrder(t *testing.T) {
	_, v, _, _ := review(t, fx("failing", "plan.json"))
	sorted := append([]verdict.Finding{}, v.Findings...)
	verdict.Sort(sorted)
	for i := range sorted {
		if sorted[i].ID != v.Findings[i].ID {
			t.Fatalf("finding %d is %s, want %s", i, v.Findings[i].ID, sorted[i].ID)
		}
	}
	// identity before path, as kind order says.
	if v.Findings[0].Kind != "identity" || v.Findings[len(v.Findings)-1].Kind != "path" {
		t.Fatalf("kinds not in order: first %s last %s", v.Findings[0].Kind, v.Findings[len(v.Findings)-1].Kind)
	}
	_, again, _, _ := review(t, fx("failing", "plan.json"))
	a, _ := json.Marshal(v)
	b, _ := json.Marshal(again)
	if string(a) != string(b) {
		t.Fatal("two runs differ")
	}
}

func TestAllThreeInputKindsGiveTheSamePassingFindings(t *testing.T) {
	summary := func(v verdict.Verdict) []string {
		var out []string
		for _, f := range v.Findings {
			if f.Kind == "identity" || f.Kind == "path" {
				out = append(out, f.Kind+" "+f.Action+" "+f.Result)
			}
		}
		return out
	}
	_, tf, _, _ := review(t, fx("passing", "plan.json"))
	code, cfn, _, _ := review(t, fx("cloudformation", "passing", "changeset.json"), "--template", fx("cloudformation", "passing", "template.json"), "--account-id", "111111111111", "--region", "eu-north-1")
	if code != ExitOK {
		t.Fatalf("change set exit %d", code)
	}
	code, cdk, _, _ := review(t, fx("cdk", "passing"))
	if code != ExitOK {
		t.Fatalf("cdk exit %d", code)
	}
	code, tpl, _, _ := review(t, fx("cloudformation", "passing", "template.json"), "--account-id", "111111111111", "--region", "eu-north-1")
	if code != ExitOK {
		t.Fatalf("template exit %d", code)
	}
	want := strings.Join(summary(tf), "\n")
	for name, v := range map[string]verdict.Verdict{"change set": cfn, "cdk": cdk, "template": tpl} {
		if got := strings.Join(summary(v), "\n"); got != want {
			t.Fatalf("%s:\n%s\nwant:\n%s", name, got, want)
		}
	}
}

func TestReviewAcceptsAYAMLTemplate(t *testing.T) {
	dir := t.TempDir()
	body := []byte("Resources:\n  Bucket:\n    Type: AWS::S3::Bucket\n    Properties:\n      BucketName: data\n")
	for _, name := range []string{"template.yaml", "template.yml"} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, body, 0o644); err != nil {
			t.Fatal(err)
		}
		code, _, out, errout := review(t, p)
		if code != ExitOK || out == "" {
			t.Fatalf("%s: exit %d\nstdout: %s\nstderr: %s", name, code, out, errout)
		}
	}
}

func TestFlagsMayComeAfterThePlan(t *testing.T) {
	code, v, _, _ := review(t, fx("passing", "plan.json"), "--scp", fx("scp", "deny-get-object.json"))
	if code != ExitOK {
		t.Fatalf("exit %d", code)
	}
	if f := pick(t, v, "identity", appARN, "s3:GetObject"); f.Result != verdict.Deny || f.Evidence[0] != "scp:DenyGetObject" {
		t.Fatalf("%+v", f)
	}
}

func TestSCPFlagAppliesTheFile(t *testing.T) {
	_, v, _, _ := review(t, "--scp", fx("passing", "scp.json"), fx("passing", "plan.json"))
	if f := pick(t, v, "identity", appARN, "s3:GetObject"); f.Result != verdict.Allow {
		t.Fatalf("%+v", f)
	}
	for _, e := range pick(t, v, "identity", appARN, "s3:GetObject").Evidence {
		if e == "scp:not-applied" {
			t.Fatal("an SCP was passed but the finding says it was not applied")
		}
	}
	_, v, _, _ = review(t, fx("passing", "plan.json"))
	found := false
	for _, e := range pick(t, v, "identity", appARN, "s3:GetObject").Evidence {
		found = found || e == "scp:not-applied"
	}
	if !found {
		t.Fatal("no SCP file, but the finding does not say the layer was not applied")
	}
}

func TestNothingIsWrittenAndTheRawPlanIsNotInTheVerdict(t *testing.T) {
	dir := t.TempDir()
	old, _ := os.Getwd()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(old)
	plan, _ := filepath.Abs(filepath.Join(old, fx("passing", "plan.json")))

	rules, _ := filepath.Abs(filepath.Join(old, fx("rules", "empty.json")))
	code, _, out, errout := review(t, plan, "--rules", rules)
	if code != ExitOK {
		t.Fatalf("exit %d: %s", code, errout)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Fatalf("review wrote files: %v", entries)
	}
	for _, leak := range []string{"resource_changes", "terraform_version", "format_version", "\"before\"", "\"after\""} {
		if strings.Contains(out, leak) || strings.Contains(errout, leak) {
			t.Fatalf("raw plan content %q reached the output", leak)
		}
	}
}

func TestSecretShapedValuesNeverReachTheOutputAndSkippedTypesAreNamed(t *testing.T) {
	code, _, out, errout := review(t, fx("secret", "plan.json"))
	if code != ExitOK {
		t.Fatalf("exit %d: %s", code, errout)
	}
	if strings.Contains(out+errout, "AKIA") {
		t.Fatalf("secret reached the output:\n%s\n%s", out, errout)
	}
	if !strings.Contains(errout, "dropped 1 secret-shaped value(s)") || !strings.Contains(errout, "skipped type: aws_cloudwatch_log_group (2)") {
		t.Fatalf("stderr = %q", errout)
	}
}

func TestInputErrorsExitTwoWithoutLeakingSecrets(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	secretRequired := write("secret.json", `{"format_version":"1.2","resource_changes":[{"address":"aws_s3_bucket_policy.p","type":"aws_s3_bucket_policy","change":{"actions":["create"],"after":{"bucket":"b","policy":"AKIAIOSFODNN7EXAMPLE"}}}]}`)
	cases := map[string][]string{
		"not json":                    {write("a.txt", "plan")},
		"json but not a plan":         {write("b.json", `{"hello":"world"}`)},
		"terraform with no list":      {write("c.json", `{"format_version":"1.2"}`)},
		"missing file":                {filepath.Join(dir, "nope.json")},
		"change set without template": {fx("cloudformation", "passing", "changeset.json")},
		"missing template":            {fx("cloudformation", "passing", "changeset.json"), "--template", filepath.Join(dir, "nope.json")},
		"missing scp":                 {fx("passing", "plan.json"), "--scp", filepath.Join(dir, "nope.json")},
		"scp not json":                {fx("passing", "plan.json"), "--scp", write("scp.txt", "x")},
		"scp without statement":       {fx("passing", "plan.json"), "--scp", write("scp.json", `{"Version":"2012-10-17"}`)},
		"directory without manifest":  {dir + "/"},
		"secret in a required field":  {secretRequired},
		"no plan argument":            {},
		"two plan arguments":          {fx("passing", "plan.json"), fx("failing", "plan.json")},
		"unknown flag":                {"--nope", fx("passing", "plan.json")},
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			code, _, out, errout := review(t, args...)
			if code != ExitUsage {
				t.Fatalf("exit %d, want 2\nstdout: %s\nstderr: %s", code, out, errout)
			}
			if out != "" {
				t.Fatalf("a verdict was printed on an input error: %s", out)
			}
			if strings.Contains(errout, "AKIA") {
				t.Fatalf("stderr leaks a secret: %s", errout)
			}
			if errout == "" {
				t.Fatal("no explanation on stderr")
			}
		})
	}
}

func TestReviewHelpExitsZero(t *testing.T) {
	code, out, _ := run("review", "--help")
	if code != ExitOK || !strings.Contains(out, "--scp") || !strings.Contains(out, "--rules") {
		t.Fatalf("exit %d out %q", code, out)
	}
}

func TestGoldenReviewVerdicts(t *testing.T) {
	type goldenCase struct {
		args []string
		code int
	}
	for name, c := range map[string]goldenCase{
		"review-passing":       {[]string{fx("passing", "plan.json"), "--scp", fx("passing", "scp.json")}, ExitOK},
		"review-rules-failing": {[]string{fx("failing", "plan.json"), "--rules", fx("rules", "architect.yaml")}, ExitFail},
		"review-failing":       {[]string{fx("failing", "plan.json")}, ExitOK},
	} {
		t.Run(name, func(t *testing.T) {
			code, _, out, errout := review(t, c.args...)
			if code != c.code {
				t.Fatalf("exit %d, want %d: %s", code, c.code, errout)
			}
			path := filepath.Join(golden, name+".verdict.json")
			if *update {
				if err := os.WriteFile(path, []byte(out), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if out != string(want) {
				t.Fatalf("verdict differs from %s; rerun with -update if intended", path)
			}
		})
	}
}

func rulesFile(name string) string { return fx("rules", name) }

func ruleResults(v verdict.Verdict) map[string]string {
	m := map[string]string{}
	for _, f := range v.Findings {
		if f.Kind == "rule" {
			m[f.RuleID] = f.Result
		}
	}
	return m
}

func TestRulesFlagAddsRuleFindingsAfterTheOthers(t *testing.T) {
	code, v, _, errout := review(t, fx("passing", "plan.json"), "--rules", rulesFile("architect.yaml"))
	if code != ExitOK {
		t.Fatalf("exit %d: %s", code, errout)
	}
	got := ruleResults(v)
	for _, id := range []string{"eu-only", "no-public-data", "no-cross-account", "app-reads"} {
		if got[id] != verdict.Allow {
			t.Fatalf("%s = %q (%v)", id, got[id], got)
		}
	}
	if last := v.Findings[len(v.Findings)-1]; last.Kind != "rule" || last.RuleID == "" {
		t.Fatalf("last finding %+v", last)
	}
}

func TestFailingFixtureCarriesTheRuleIDs(t *testing.T) {
	_, v, out, _ := review(t, fx("failing", "plan.json"), "--rules", rulesFile("architect.json"))
	got := ruleResults(v)
	for _, id := range []string{"no-public-data", "no-cross-account", "app-reads"} {
		if got[id] != verdict.Deny || !strings.Contains(out, `"rule_id": "`+id+`"`) {
			t.Fatalf("%s = %q", id, got[id])
		}
	}
}

func TestInvalidRuleFileExitsTwoBeforeAnythingIsJudged(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "rules.yaml")
	if err := os.WriteFile(bad, []byte("version: 1\nrules:\n  - id: x\n    kind: shell\n    command: ls\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, rules := range map[string]string{"invalid": bad, "missing": filepath.Join(dir, "nope.yaml")} {
		code, _, out, errout := review(t, fx("passing", "plan.json"), "--rules", rules)
		if code != ExitUsage || out != "" || errout == "" {
			t.Fatalf("%s: exit %d stdout %q stderr %q", name, code, out, errout)
		}
	}
}

func TestEmptyRuleListStillPrintsFindings(t *testing.T) {
	code, v, _, _ := review(t, fx("passing", "plan.json"), "--rules", rulesFile("empty.json"))
	if code != ExitOK || len(v.Findings) == 0 || len(ruleResults(v)) != 0 {
		t.Fatalf("exit %d, %d findings, rules %v", code, len(v.Findings), ruleResults(v))
	}
}

// ---- exit codes ----

func TestExitZeroWhenNoRuleFails(t *testing.T) {
	code, _, _, errout := review(t, fx("passing", "plan.json"), "--rules", rulesFile("architect.yaml"))
	if code != ExitOK || strings.Contains(errout, "FAIL") {
		t.Fatalf("exit %d stderr %q", code, errout)
	}
}

func TestExitOneWhenARuleFailsAndStdoutNamesTheRuleAndTheFinding(t *testing.T) {
	code, v, out, errout := review(t, fx("failing", "plan.json"), "--rules", rulesFile("architect.yaml"))
	if code != ExitFail {
		t.Fatalf("exit %d, want 1", code)
	}
	for _, id := range []string{"no-public-data", "no-cross-account", "app-reads"} {
		var f verdict.Finding
		for _, x := range v.Findings {
			if x.RuleID == id {
				f = x
			}
		}
		if f.ID == "" {
			t.Fatalf("no finding for rule %s", id)
		}
		if !strings.Contains(out, `"rule_id": "`+id+`"`) || !strings.Contains(out, `"id": "`+f.ID+`"`) {
			t.Fatalf("stdout does not name rule %s and finding %s", id, f.ID)
		}
		if !strings.Contains(errout, "FAIL "+id+": "+f.ID) {
			t.Fatalf("stderr does not name rule %s and finding %s:\n%s", id, f.ID, errout)
		}
	}
	if strings.Contains(errout, "FAIL eu-only") {
		t.Fatal("a passing rule was reported as failing")
	}
}

func TestExitOneWhenARuleCouldNotBeProved(t *testing.T) {
	// The bucket gives no region, so the region rule cannot be proved: unknown fails the rule.
	dir := t.TempDir()
	raw, _ := os.ReadFile(fx("passing", "plan.json"))
	var plan map[string]any
	if err := json.Unmarshal(raw, &plan); err != nil {
		t.Fatal(err)
	}
	for _, rc := range plan["resource_changes"].([]any) {
		after := rc.(map[string]any)["change"].(map[string]any)["after"].(map[string]any)
		delete(after, "region")
	}
	b, _ := json.Marshal(plan)
	p := filepath.Join(dir, "plan.json")
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	code, v, _, errout := review(t, p, "--rules", rulesFile("architect.yaml"))
	if code != ExitFail || ruleResults(v)["eu-only"] != verdict.Unknown || !strings.Contains(errout, "FAIL eu-only") {
		t.Fatalf("exit %d, eu-only = %q\n%s", code, ruleResults(v)["eu-only"], errout)
	}
}

func TestMissingRuleFileExitsTwo(t *testing.T) {
	// Not passed at all: a review with no rules cannot fail, so it must not quietly pass.
	code, _, out := func() (int, string, string) { c, o, e := run("review", fx("passing", "plan.json")); return c, e, o }()
	if code != ExitUsage || out != "" {
		t.Fatalf("exit %d stdout %q", code, out)
	}
	code, _, out2, errout := review(t, fx("passing", "plan.json"), "--rules", filepath.Join(t.TempDir(), "rules.yaml"))
	if code != ExitUsage || out2 != "" || !strings.Contains(errout, "cannot read") {
		t.Fatalf("exit %d stdout %q stderr %q", code, out2, errout)
	}
}

func TestExitTwoForAnUnreadablePlanSCPOrRules(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"plan not json":  {bad},
		"plan missing":   {filepath.Join(dir, "nope.json")},
		"scp not json":   {fx("passing", "plan.json"), "--scp", bad},
		"scp missing":    {fx("passing", "plan.json"), "--scp", filepath.Join(dir, "nope.json")},
		"rules not yaml": {fx("passing", "plan.json"), "--rules", bad},
	} {
		code, _, out, _ := review(t, args...)
		if code != ExitUsage || out != "" {
			t.Fatalf("%s: exit %d stdout %q", name, code, out)
		}
	}
}

func TestEmptyRuleListExitsZeroAndStillPrintsFindings(t *testing.T) {
	code, v, out, _ := review(t, fx("failing", "plan.json"), "--rules", rulesFile("empty.json"))
	if code != ExitOK || len(v.Findings) == 0 || out == "" {
		t.Fatalf("exit %d, %d findings", code, len(v.Findings))
	}
}

func TestEveryExitCodeMeansOneThing(t *testing.T) {
	// 0, 1 and 2 are the only codes review returns.
	cases := [][]string{
		{fx("passing", "plan.json"), "--rules", rulesFile("architect.yaml")},
		{fx("failing", "plan.json"), "--rules", rulesFile("architect.yaml")},
		{"nope.json", "--rules", rulesFile("architect.yaml")},
		{},
		{"--help"},
	}
	for _, args := range cases {
		code, _, _ := run(append([]string{"review"}, args...)...)
		if code != 0 && code != 1 && code != 2 {
			t.Fatalf("%v: exit %d", args, code)
		}
	}
}

// ---- v2 ----

func v2(parts ...string) string { return fx(append([]string{"v2"}, parts...)...) }

var v2Rules = fx("rules", "architect-v2.json")

func actionsOf(v verdict.Verdict, kind string) map[string]string {
	out := map[string]string{}
	for _, f := range v.Findings {
		if f.Kind == kind {
			out[f.Subject+" "+f.Action] = f.Result
		}
	}
	return out
}

func TestThePassingV2FixturePrintsAnAllowAndAReachablePath(t *testing.T) {
	code, v, _, errout := review(t, v2("passing", "plan.json"), "--rules", v2Rules)
	if code != ExitOK {
		t.Fatalf("exit %d\n%s", code, errout)
	}
	id := actionsOf(v, "identity")
	for _, action := range []string{"s3:GetObject", "kms:Decrypt", "secretsmanager:GetSecretValue", "dynamodb:GetItem"} {
		if id[appARN+" "+action] != verdict.Allow {
			t.Errorf("%s = %q", action, id[appARN+" "+action])
		}
	}
	// The path crosses a fully stated network ACL, and the evidence names it.
	var path verdict.Finding
	for _, f := range v.Findings {
		if f.Kind == "path" && f.Action == "reach-s3" {
			path = f
		}
	}
	if path.Result != verdict.Reachable || !strings.Contains(strings.Join(path.Evidence, " "), "network-acl:aws_network_acl.private") {
		t.Fatalf("%+v", path)
	}
	for _, f := range v.Findings {
		if f.Kind == "rule" && f.Result != verdict.Allow {
			t.Errorf("rule %s = %s", f.RuleID, f.Result)
		}
	}
}

func TestV2InputsInAllThreeShapesAgreeOnEveryRule(t *testing.T) {
	cfn := func(shape string) (int, verdict.Verdict) {
		code, v, _, _ := review(t, v2("cloudformation", shape, "changeset.json"), "--template", v2("cloudformation", shape, "template.json"),
			"--account-id", "111111111111", "--region", "eu-north-1", "--rules", v2Rules)
		return code, v
	}
	for _, shape := range []string{"passing", "failing"} {
		wantCode := ExitOK
		if shape == "failing" {
			wantCode = ExitFail
		}
		tfCode, tf, _, _ := review(t, v2(shape, "plan.json"), "--rules", v2Rules)
		cfnCode, cf := cfn(shape)
		cdkCode, cd, _, _ := review(t, v2("cdk", shape), "--rules", v2Rules)
		for name, code := range map[string]int{"terraform": tfCode, "change set": cfnCode, "cdk": cdkCode} {
			if code != wantCode {
				t.Errorf("%s %s: exit %d, want %d", name, shape, code, wantCode)
			}
		}
		want := ruleResults(tf)
		for name, v := range map[string]verdict.Verdict{"change set": cf, "cdk": cd} {
			if got := ruleResults(v); !equalMaps(got, want) {
				t.Errorf("%s %s: rules %v, want %v", name, shape, got, want)
			}
		}
	}
}

func equalMaps(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func TestTheFailingV2FixtureNamesTheDataRules(t *testing.T) {
	code, v, out, errout := review(t, v2("failing", "plan.json"), "--rules", v2Rules)
	if code != ExitFail {
		t.Fatalf("exit %d", code)
	}
	for _, id := range []string{"app-decrypts", "app-reads-secret", "app-reads-orders", "no-public-data", "no-cross-account", "app-reads"} {
		if ruleResults(v)[id] != verdict.Deny || !strings.Contains(out, `"rule_id": "`+id+`"`) || !strings.Contains(errout, "FAIL "+id+":") {
			t.Errorf("rule %s = %q", id, ruleResults(v)[id])
		}
	}
}

func TestSessionPolicyAndRCPFlagsApplyTheFiles(t *testing.T) {
	_, v, _, _ := review(t, v2("passing", "plan.json"), "--rules", v2Rules, "--session-policy", fx("session", "deny-data.json"))
	id := actionsOf(v, "identity")
	for _, action := range []string{"kms:Decrypt", "secretsmanager:GetSecretValue", "dynamodb:GetItem"} {
		if id[appARN+" "+action] != verdict.Deny {
			t.Errorf("session policy: %s = %q", action, id[appARN+" "+action])
		}
	}
	_, v, _, _ = review(t, v2("passing", "plan.json"), "--rules", v2Rules, "--rcp", fx("rcp", "deny-data.json"), "--rcp", fx("rcp", "deny-data.json"))
	if got := actionsOf(v, "identity")[appARN+" kms:Decrypt"]; got != verdict.Deny {
		t.Errorf("rcp: kms:Decrypt = %q", got)
	}
	// Without the files, every role finding says the layers were not applied.
	_, v, _, _ = review(t, v2("passing", "plan.json"), "--rules", v2Rules)
	for _, f := range v.Findings {
		if f.Kind != "identity" || !strings.HasPrefix(f.Subject, appARN) {
			continue
		}
		joined := strings.Join(f.Evidence, " ")
		for _, marker := range []string{"scp:not-applied", "session:not-applied", "rcp:not-applied"} {
			if !strings.Contains(joined, marker) {
				t.Fatalf("%s lacks %s: %v", f.ID, marker, f.Evidence)
			}
		}
	}
}

func TestSessionAndRCPFileErrorsExitTwoAndSecretsAreDropped(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.json")
	nostmt := filepath.Join(dir, "nostmt.json")
	if err := os.WriteFile(bad, []byte("not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nostmt, []byte(`{"Version":"2012-10-17"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"session policy missing":      {"--session-policy", filepath.Join(dir, "nope.json")},
		"session policy not json":     {"--session-policy", bad},
		"session policy no statement": {"--session-policy", nostmt},
		"rcp missing":                 {"--rcp", filepath.Join(dir, "nope.json")},
		"rcp not json":                {"--rcp", bad},
		"rcp no statement":            {"--rcp", nostmt},
	} {
		code, _, out, errout := review(t, append([]string{v2("passing", "plan.json"), "--rules", v2Rules}, args...)...)
		if code != ExitUsage || out != "" || errout == "" {
			t.Errorf("%s: exit %d stdout %q stderr %q", name, code, out, errout)
		}
	}
	// A secret-shaped value in a session policy is dropped, counted, and never printed.
	key := "AKIA" + "IOSFODNN7EXAMPLE"
	p := filepath.Join(dir, "session.json")
	if err := os.WriteFile(p, []byte(`{"Statement":[{"Sid":"`+key+`","Effect":"Allow","Action":"*","Resource":"*"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, out, errout := review(t, v2("passing", "plan.json"), "--rules", v2Rules, "--session-policy", p)
	if code == ExitUsage || strings.Contains(out+errout, "AKIA") || !strings.Contains(errout, "secret-shaped value(s)") {
		t.Fatalf("exit %d\n%s", code, errout)
	}
}

func TestTheV1PassingFixtureStillPrintsTheSameFindings(t *testing.T) {
	_, v, _, _ := review(t, fx("passing", "plan.json"), "--rules", fx("rules", "architect.yaml"))
	got := map[string]string{}
	for _, f := range v.Findings {
		// The paths to KMS, Secrets Manager, and DynamoDB are new findings (decision 0007); the rest must not move.
		if f.Kind == "path" && f.Action != "reach-s3" {
			continue
		}
		got[f.ID] = f.Result
	}
	want := map[string]string{
		"identity:" + appARN + ":s3:GetObject:sightline-data":    verdict.Allow,
		"identity:" + appARN + ":s3:PutObject:sightline-data":    verdict.Deny,
		"identity:" + appARN + ":s3:DeleteObject:sightline-data": verdict.Deny,
		"identity:" + appARN + ":s3:ListBucket:sightline-data":   verdict.Deny,
		"path:aws_subnet.private:reach-s3:s3":                    verdict.Reachable,
		"rule:eu-only:regions:eu-north-1":                        verdict.Allow,
		"rule:no-public-data:arn:aws:s3:::sightline-data":        verdict.Allow,
		"rule:no-cross-account:arn:aws:s3:::sightline-data":      verdict.Allow,
		"rule:app-reads:arn:aws:s3:::sightline-data":             verdict.Allow,
	}
	if !equalMaps(got, want) {
		t.Fatalf("findings changed:\n got %v\nwant %v", got, want)
	}
}

func TestV2ReviewWritesNothingAndKeepsTheRawPlanOut(t *testing.T) {
	dir := t.TempDir()
	old, _ := os.Getwd()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(old)
	abs := func(p string) string { a, _ := filepath.Abs(filepath.Join(old, p)); return a }
	code, _, out, errout := review(t, abs(v2("passing", "plan.json")), "--rules", abs(v2Rules), "--session-policy", abs(fx("session", "allow-data.json")), "--rcp", abs(fx("rcp", "deny-data.json")))
	if code != ExitOK && code != ExitFail {
		t.Fatalf("exit %d: %s", code, errout)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("review wrote files: %v", entries)
	}
	for _, leak := range []string{"resource_changes", "terraform_version", "\"before\"", "\"after\"", "AKIA"} {
		if strings.Contains(out, leak) || strings.Contains(errout, leak) {
			t.Fatalf("%q reached the output", leak)
		}
	}
}

func TestGoldenV2ReviewVerdicts(t *testing.T) {
	type goldenCase struct {
		args []string
		code int
	}
	for name, c := range map[string]goldenCase{
		"review-v2-passing":      {[]string{v2("passing", "plan.json"), "--rules", v2Rules}, ExitOK},
		"review-v2-failing":      {[]string{v2("failing", "plan.json"), "--rules", v2Rules}, ExitFail},
		"review-v2-session-deny": {[]string{v2("passing", "plan.json"), "--rules", v2Rules, "--session-policy", fx("session", "deny-data.json")}, ExitOK},
	} {
		t.Run(name, func(t *testing.T) {
			code, _, out, errout := review(t, c.args...)
			if code != c.code {
				t.Fatalf("exit %d, want %d: %s", code, c.code, errout)
			}
			path := filepath.Join(golden, name+".verdict.json")
			if *update {
				if err := os.WriteFile(path, []byte(out), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if out != string(want) {
				t.Fatalf("verdict differs from %s; rerun with -update if intended", path)
			}
		})
	}
}

// ---- the live read ----

type liveFake struct{ calls []string }

func (f *liveFake) ManagedPolicy(_ context.Context, arn string) (graph.RawPolicy, error) {
	f.calls = append(f.calls, "ManagedPolicy "+arn)
	return nil, live.ErrNotFound
}

func (f *liveFake) RouteTableFor(_ context.Context, subnetID, vpcID string) (live.RouteTable, error) {
	f.calls = append(f.calls, "RouteTableFor "+subnetID+" "+vpcID)
	return live.RouteTable{ID: "rtb-0123456789abcdef0", VPCID: vpcID, Routes: []live.Route{{Destination: "pl-6ea54007", TargetKind: graph.TargetGatewayEndpoint, Target: "vpce-0123456789abcdef0"}}}, nil
}

func (f *liveFake) RouteTableByID(_ context.Context, id string) (live.RouteTable, error) {
	f.calls = append(f.calls, "RouteTableByID "+id)
	return live.RouteTable{ID: id, VPCID: "vpc-0123456789abcdef0", Routes: []live.Route{{Destination: "pl-6ea54007", TargetKind: graph.TargetGatewayEndpoint, Target: "vpce-0123456789abcdef0"}}}, nil
}

func (f *liveFake) Subnet(context.Context, string) (live.SubnetInfo, error) {
	return live.SubnetInfo{}, live.ErrNotFound
}

func (f *liveFake) InternetGateway(context.Context, string) (live.IGWInfo, error) {
	return live.IGWInfo{}, live.ErrNotFound
}

func (f *liveFake) NATGateway(context.Context, string) (live.NATInfo, error) {
	return live.NATInfo{}, live.ErrNotFound
}

func (f *liveFake) VPCEndpoint(_ context.Context, id string) (live.EndpointInfo, error) {
	f.calls = append(f.calls, "VPCEndpoint "+id)
	return live.EndpointInfo{ID: id, VPCID: "vpc-0123456789abcdef0", Type: "Gateway", Service: "com.amazonaws.eu-north-1.s3"}, nil
}

func (f *liveFake) NetworkACLFor(context.Context, string) (live.ACLInfo, error) {
	return live.ACLInfo{}, live.ErrNotFound
}

func (f *liveFake) PrefixList(context.Context, string) (live.PrefixListInfo, error) {
	return live.PrefixListInfo{}, live.ErrNotFound
}

func (f *liveFake) SecurityGroup(context.Context, string) (live.SecurityGroupInfo, error) {
	return live.SecurityGroupInfo{}, live.ErrNotFound
}

func (f *liveFake) KeyPolicy(context.Context, string) (graph.RawPolicy, error) {
	return nil, live.ErrNotFound
}

// withLive installs a LiveAPI for one test.
func withLive(t *testing.T, f func(ctx context.Context, region string) (live.API, error)) {
	t.Helper()
	old := LiveAPI
	LiveAPI = f
	t.Cleanup(func() { LiveAPI = old })
}

// existingVPCPlan is a plan whose subnet sits in an existing VPC and states no route table.
func existingVPCPlan(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "plan.json")
	plan := `{"format_version":"1.2","resource_changes":[
	 {"address":"aws_subnet.app","type":"aws_subnet","change":{"actions":["create"],"after":{"vpc_id":"vpc-0123456789abcdef0","cidr_block":"10.0.1.0/24"}}}]}`
	if err := os.WriteFile(p, []byte(plan), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func pathResult(v verdict.Verdict) string {
	for _, f := range v.Findings {
		if f.Kind == "path" && f.Action == "reach-s3" {
			return f.Result
		}
	}
	return ""
}

func TestTheDefaultBuildHasNoLiveReadAndSaysSo(t *testing.T) {
	withLive(t, nil)
	code, _, out, errout := review(t, fx("passing", "plan.json"), "--rules", fx("rules", "architect.yaml"), "--live")
	if code != ExitUsage || out != "" || !strings.Contains(errout, "needs the sightline-live build") || !strings.Contains(errout, "makes no network call") {
		t.Fatalf("exit %d stdout %q stderr %q", code, out, errout)
	}
}

func TestTheLiveReadRunsOnlyWhenTheFlagIsSet(t *testing.T) {
	called := false
	withLive(t, func(context.Context, string) (live.API, error) {
		called = true
		return &liveFake{}, nil
	})
	plan := existingVPCPlan(t)
	code, v, _, errout := review(t, plan)
	if code != ExitOK || called || strings.Contains(errout, "live:") || pathResult(v) != verdict.Unknown {
		t.Fatalf("flag unset: exit %d called %v path %s\n%s", code, called, pathResult(v), errout)
	}
	// The same input with the flag resolves the hop.
	fake := &liveFake{}
	withLive(t, func(_ context.Context, region string) (live.API, error) {
		called = true
		if region != "eu-north-1" {
			t.Errorf("region = %q", region)
		}
		return fake, nil
	})
	code, v, _, errout = review(t, plan, "--live", "--region", "eu-north-1")
	if code != ExitOK || !called || pathResult(v) != verdict.Reachable {
		t.Fatalf("flag set: exit %d called %v path %s\n%s", code, called, pathResult(v), errout)
	}
	if !strings.Contains(errout, "live: resolved route table rtb-0123456789abcdef0 of subnet aws_subnet.app") || !strings.Contains(errout, "live: resolved VPC endpoint vpce-0123456789abcdef0") {
		t.Fatalf("stderr:\n%s", errout)
	}
	// Only ids went out: the plan's subnet had none, and the VPC and endpoint ids are the only arguments.
	want := []string{"RouteTableFor  vpc-0123456789abcdef0", "VPCEndpoint vpce-0123456789abcdef0"}
	if strings.Join(fake.calls, "|") != strings.Join(want, "|") {
		t.Fatalf("calls = %v, want %v", fake.calls, want)
	}
}

func TestAMissingCredentialLeavesTheHopUnknownAndTheReviewRuns(t *testing.T) {
	withLive(t, func(context.Context, string) (live.API, error) { return nil, live.ErrNoCredentials })
	code, v, out, errout := review(t, existingVPCPlan(t), "--live")
	if code != ExitOK || out == "" || pathResult(v) != verdict.Unknown || !strings.Contains(errout, "live: could not start the live read: no credentials") {
		t.Fatalf("exit %d path %s\n%s", code, pathResult(v), errout)
	}
}

func TestADeniedLiveCallNamesTheGapAndDoesNotFlipTheResult(t *testing.T) {
	withLive(t, func(context.Context, string) (live.API, error) { return &deniedAPI{}, nil })
	code, v, _, errout := review(t, existingVPCPlan(t), "--live")
	if code != ExitOK || pathResult(v) == verdict.Reachable || !strings.Contains(errout, "live: could not resolve route table of subnet aws_subnet.app: access denied") {
		t.Fatalf("exit %d path %s\n%s", code, pathResult(v), errout)
	}
}

type deniedAPI struct{ liveFake }

func (d *deniedAPI) RouteTableFor(context.Context, string, string) (live.RouteTable, error) {
	return live.RouteTable{}, live.ErrDenied
}

func TestTheOfflineFixturesGiveTheSameVerdictWithTheFlagUnsetWhateverBuildRunsThem(t *testing.T) {
	// With LiveAPI set (the live build) and the flag unset, nothing is called and nothing changes.
	run := func() string {
		_, _, out, _ := review(t, fx("passing", "plan.json"), "--rules", fx("rules", "architect.yaml"))
		return out
	}
	withLive(t, nil)
	base := run()
	called := false
	withLive(t, func(context.Context, string) (live.API, error) { called = true; return &liveFake{}, nil })
	if got := run(); got != base || called {
		t.Fatalf("the live build changed an offline verdict or called out (called=%v)", called)
	}
}

func TestReviewFormatsAndOnlyRulesFlag(t *testing.T) {
	// --format summary on failing fixture
	code, out, _ := run("review", fx("failing", "plan.json"), "--rules", fx("rules", "architect.yaml"), "--format", "summary")
	if code != ExitFail || !strings.Contains(out, "Rules:") || !strings.Contains(out, "FAIL ") {
		t.Fatalf("summary: exit %d out=%q", code, out)
	}
	// --format sarif on failing fixture
	code, out, _ = run("review", fx("failing", "plan.json"), "--rules", fx("rules", "architect.yaml"), "--format", "sarif")
	if code != ExitFail {
		t.Fatalf("sarif: exit %d", code)
	}
	var log sarifLog
	if err := json.Unmarshal([]byte(out), &log); err != nil {
		t.Fatalf("sarif json: %v\n%s", err, out)
	}
	if log.Version != "2.1.0" || len(log.Runs) != 1 || log.Runs[0].Tool.Driver.Name != "Sightline" || len(log.Runs[0].Results) == 0 {
		t.Fatalf("sarif payload = %+v", log)
	}
	// --only-rules on json
	code, out, _ = run("review", fx("passing", "plan.json"), "--rules", fx("rules", "architect.yaml"), "--only-rules")
	if code != ExitOK {
		t.Fatalf("only-rules: exit %d", code)
	}
	var v verdict.Verdict
	if err := json.Unmarshal([]byte(out), &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Findings) == 0 {
		t.Fatal("expected rule findings")
	}
	for _, f := range v.Findings {
		if f.Kind != verdict.KindRule {
			t.Fatalf("expected only rule findings, got %+v", f)
		}
	}
	// --format html on failing fixture
	code, out, _ = run("review", fx("failing", "plan.json"), "--rules", fx("rules", "architect.yaml"), "--format", "html")
	if code != ExitFail || !strings.Contains(out, "<!DOCTYPE html>") || !strings.Contains(out, "@media print") || !strings.Contains(out, ">FAIL<") || !strings.Contains(out, "Rule Verdicts") {
		t.Fatalf("html failing: exit %d out=%q", code, out)
	}
	// --format html with --only-rules omits identity and path sections
	code, out, _ = run("review", fx("passing", "plan.json"), "--rules", fx("rules", "architect.yaml"), "--format", "html", "--only-rules")
	if code != ExitOK || !strings.Contains(out, ">PASS<") || strings.Contains(out, "Identity Findings (") || strings.Contains(out, "Path Findings (") {
		t.Fatalf("html passing only-rules: exit %d", code)
	}
	// HTML output escapes untrusted strings from findings
	var buf strings.Builder
	if err := writeHTML(&buf, "<script>alert(1)</script>", verdict.New([]verdict.Finding{{
		ID: "rule:r:x", Kind: verdict.KindRule, RuleID: "r", Subject: "<b>s</b>", Action: "a", Resource: "res", Result: verdict.Deny, Evidence: []string{"<img src=x onerror=1>"},
	}})); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "<script>") || strings.Contains(buf.String(), "<img ") {
		t.Fatalf("HTML report did not escape untrusted content:\n%s", buf.String())
	}
	// Invalid format exits 2
	if code, _, errout := run("review", fx("passing", "plan.json"), "--rules", fx("rules", "architect.yaml"), "--format", "xml"); code != ExitUsage || !strings.Contains(errout, "unsupported --format") {
		t.Fatalf("bad format: exit %d stderr=%q", code, errout)
	}
}
