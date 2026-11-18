package cli

import (
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gutehall/Sightline/internal/verdict"
)

var update = flag.Bool("update", false, "rewrite golden verdicts")

const (
	fixtures = "../../test/fixtures"
	golden   = "../../test/golden"
)

func fx(parts ...string) string { return filepath.Join(append([]string{fixtures}, parts...)...) }

func review(t *testing.T, args ...string) (int, verdict.Verdict, string, string) {
	t.Helper()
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

	code, _, out, errout := review(t, plan)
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
	for name, args := range map[string][]string{
		"review-passing":       {fx("passing", "plan.json"), "--scp", fx("passing", "scp.json")},
		"review-rules-failing": {fx("failing", "plan.json"), "--rules", fx("rules", "architect.yaml")},
		"review-failing":       {fx("failing", "plan.json")},
	} {
		t.Run(name, func(t *testing.T) {
			code, _, out, errout := review(t, args...)
			if code != ExitOK {
				t.Fatalf("exit %d: %s", code, errout)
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
