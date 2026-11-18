// Package e2e is the v1 acceptance gate. It builds the real binary and runs it the way CI does:
// one plan passes, one plan fails, and a broken file is not treated as a pass.
package e2e

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

const fixtures = "../../test/fixtures"

var (
	buildOnce sync.Once
	binPath   string
	buildErr  error
)

// binary builds sightline once for the whole package.
func binary(t *testing.T) string {
	t.Helper()
	buildOnce.Do(func() {
		dir, err := os.MkdirTemp("", "sightline-e2e")
		if err != nil {
			buildErr = err
			return
		}
		binPath = filepath.Join(dir, "sightline")
		cmd := exec.Command("go", "build", "-o", binPath, "../../cmd/sightline")
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			buildErr = &buildError{err, string(out)}
		}
	})
	if buildErr != nil {
		t.Fatal(buildErr)
	}
	return binPath
}

type buildError struct {
	err error
	out string
}

func (b *buildError) Error() string { return b.err.Error() + "\n" + b.out }

type result struct {
	code           int
	stdout, stderr string
}

// sightline runs the binary with a clean environment: no AWS credentials, no proxy, no profile.
func sightline(t *testing.T, args ...string) result {
	t.Helper()
	cmd := exec.Command(binary(t), args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + t.TempDir()}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	code := 0
	if err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatal(err)
		}
		code = ee.ExitCode()
	}
	return result{code, out.String(), errb.String()}
}

func fx(parts ...string) string { return filepath.Join(append([]string{fixtures}, parts...)...) }

var rulesFile = fx("rules", "architect.yaml")

const (
	account = "111111111111"
	region  = "eu-north-1"
)

func failedRules(t *testing.T, r result) []string {
	t.Helper()
	var v struct {
		Findings []struct {
			Kind   string `json:"kind"`
			Result string `json:"result"`
			RuleID string `json:"rule_id"`
		}
	}
	if err := json.Unmarshal([]byte(r.stdout), &v); err != nil {
		t.Fatalf("stdout is not a verdict: %v\n%s", err, r.stdout)
	}
	var out []string
	for _, f := range v.Findings {
		if f.Kind == "rule" && f.Result != "allow" {
			out = append(out, f.RuleID)
		}
	}
	return out
}

func TestThePassingFixtureWithAMatchingRuleFileExitsZero(t *testing.T) {
	r := sightline(t, "review", fx("passing", "plan.json"), "--rules", rulesFile)
	if r.code != 0 {
		t.Fatalf("exit %d\nstderr: %s", r.code, r.stderr)
	}
	if got := failedRules(t, r); len(got) != 0 {
		t.Fatalf("rules failed: %v", got)
	}
	if strings.Contains(r.stderr, "FAIL") {
		t.Fatalf("stderr: %s", r.stderr)
	}
}

func TestTheFailingFixtureExitsOneAndNamesTheRule(t *testing.T) {
	r := sightline(t, "review", fx("failing", "plan.json"), "--rules", rulesFile)
	if r.code != 1 {
		t.Fatalf("exit %d, want 1\nstderr: %s", r.code, r.stderr)
	}
	want := []string{"app-reads", "no-cross-account", "no-public-data"}
	got := failedRules(t, r)
	if strings.Join(sorted(got), ",") != strings.Join(want, ",") {
		t.Fatalf("failed rules = %v, want %v", got, want)
	}
	for _, id := range want {
		if !strings.Contains(r.stdout, `"rule_id": "`+id+`"`) || !strings.Contains(r.stderr, "FAIL "+id+":") {
			t.Fatalf("rule %s is not named on stdout and stderr", id)
		}
	}
}

func TestAPlanThatIsNotJSONExitsTwo(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"plain text": "this is not a plan",
		"truncated":  `{"format_version": "1.2", "resource_changes": [`,
		"yaml":       "resource_changes:\n  - address: x\n",
		"empty":      "",
	} {
		p := filepath.Join(dir, name+".json")
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		r := sightline(t, "review", p, "--rules", rulesFile)
		if r.code != 2 || r.stdout != "" || r.stderr == "" {
			t.Fatalf("%s: exit %d stdout %q stderr %q", name, r.code, r.stdout, r.stderr)
		}
	}
}

func TestABrokenFileIsNeverTreatedAsAPass(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "rules.yaml")
	if err := os.WriteFile(bad, []byte("version: 1\nrules: [{id: x, kind: shell}]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"rule file with an unknown kind": {"review", fx("passing", "plan.json"), "--rules", bad},
		"missing rule file":              {"review", fx("passing", "plan.json"), "--rules", filepath.Join(dir, "nope.yaml")},
		"no rule file":                   {"review", fx("passing", "plan.json")},
		"missing plan":                   {"review", filepath.Join(dir, "nope.json"), "--rules", rulesFile},
		"missing scp":                    {"review", fx("passing", "plan.json"), "--rules", rulesFile, "--scp", filepath.Join(dir, "nope.json")},
	} {
		if r := sightline(t, args...); r.code != 2 || r.stdout != "" {
			t.Fatalf("%s: exit %d stdout %q stderr %q", name, r.code, r.stdout, r.stderr)
		}
	}
}

func TestTheSameShapesAsACloudFormationChangeSetAndACDKSynthDirectory(t *testing.T) {
	cfn := func(shape string) result {
		return sightline(t, "review", fx("cloudformation", shape, "changeset.json"),
			"--template", fx("cloudformation", shape, "template.json"),
			"--account-id", account, "--region", region, "--rules", rulesFile)
	}
	cdk := func(shape string) result {
		return sightline(t, "review", fx("cdk", shape), "--rules", rulesFile)
	}
	if r := cfn("passing"); r.code != 0 {
		t.Fatalf("change set passing: exit %d\n%s", r.code, r.stderr)
	}
	if r := cdk("passing"); r.code != 0 {
		t.Fatalf("cdk passing: exit %d\n%s", r.code, r.stderr)
	}
	for name, r := range map[string]result{"change set": cfn("failing"), "cdk": cdk("failing")} {
		if r.code != 1 {
			t.Fatalf("%s failing: exit %d, want 1\n%s", name, r.code, r.stderr)
		}
		got := strings.Join(sorted(failedRules(t, r)), ",")
		if got != "app-reads,no-cross-account,no-public-data" {
			t.Fatalf("%s failing: failed rules = %s", name, got)
		}
	}
	// The three inputs agree rule by rule, not only on the exit code.
	tf := sightline(t, "review", fx("failing", "plan.json"), "--rules", rulesFile)
	if a, b := strings.Join(sorted(failedRules(t, tf)), ","), strings.Join(sorted(failedRules(t, cfn("failing"))), ","); a != b {
		t.Fatalf("terraform failed %s, change set failed %s", a, b)
	}
}

func TestNeitherRunMakesAnAWSCall(t *testing.T) {
	// The binary has no network client at all: no AWS SDK, no net/http, no TLS, no sockets package.
	out, err := exec.Command("go", "list", "-deps", "../../cmd/sightline").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, pkg := range strings.Fields(string(out)) {
		for _, banned := range []string{"aws", "net/http", "crypto/tls", "net/rpc", "net/smtp"} {
			if strings.Contains(strings.ToLower(pkg), banned) {
				t.Fatalf("the binary links %s", pkg)
			}
		}
		if pkg == "net" {
			t.Fatal("the binary links the net package")
		}
	}
	mods, err := exec.Command("go", "list", "-m", "all").Output()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(string(mods)), "aws") {
		t.Fatalf("an AWS module is in the module graph:\n%s", mods)
	}
	// And it runs to completion with no credentials, no profile, and no network settings.
	if r := sightline(t, "review", fx("passing", "plan.json"), "--rules", rulesFile); r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
}

func TestOutputIsStableAcrossRuns(t *testing.T) {
	a := sightline(t, "review", fx("failing", "plan.json"), "--rules", rulesFile)
	b := sightline(t, "review", fx("failing", "plan.json"), "--rules", rulesFile)
	if a.stdout != b.stdout || a.stderr != b.stderr || a.code != b.code {
		t.Fatal("two runs differ")
	}
}

func sorted(in []string) []string {
	out := append([]string{}, in...)
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

// ---- the v2 gate ----

var v2RulesFile = fx("rules", "architect-v2.json")

var v2FailedRules = "app-decrypts,app-reads,app-reads-orders,app-reads-secret,no-cross-account,no-public-data"

func v2Run(t *testing.T, input string, extra ...string) result {
	t.Helper()
	switch input {
	case "terraform":
		return sightline(t, append([]string{"review", fx("v2", extraShape(extra), "plan.json"), "--rules", v2RulesFile}, filtered(extra)...)...)
	case "change set":
		return sightline(t, append([]string{"review", fx("v2/cloudformation", extraShape(extra), "changeset.json"),
			"--template", fx("v2/cloudformation", extraShape(extra), "template.json"), "--account-id", account, "--region", region, "--rules", v2RulesFile}, filtered(extra)...)...)
	}
	return sightline(t, append([]string{"review", fx("v2/cdk", extraShape(extra)), "--rules", v2RulesFile}, filtered(extra)...)...)
}

// extraShape and filtered split a shape name ("passing" or "failing") from flags.
func extraShape(extra []string) string {
	for _, e := range extra {
		if e == "passing" || e == "failing" {
			return e
		}
	}
	return "passing"
}

func filtered(extra []string) []string {
	var out []string
	for _, e := range extra {
		if e != "passing" && e != "failing" {
			out = append(out, e)
		}
	}
	return out
}

var inputs = []string{"terraform", "change set", "cdk"}

func TestThePassingV2FixtureExitsZeroInAllThreeInputs(t *testing.T) {
	for _, in := range inputs {
		r := v2Run(t, in, "passing")
		if r.code != 0 {
			t.Fatalf("%s: exit %d\n%s", in, r.code, r.stderr)
		}
		if got := failedRules(t, r); len(got) != 0 {
			t.Fatalf("%s: rules failed: %v", in, got)
		}
	}
}

func TestTheFailingV2FixtureExitsOneAndNamesTheRulesInAllThreeInputs(t *testing.T) {
	for _, in := range inputs {
		r := v2Run(t, in, "failing")
		if r.code != 1 {
			t.Fatalf("%s: exit %d, want 1\n%s", in, r.code, r.stderr)
		}
		if got := strings.Join(sorted(failedRules(t, r)), ","); got != v2FailedRules {
			t.Fatalf("%s: failed rules = %s, want %s", in, got, v2FailedRules)
		}
		for _, id := range strings.Split(v2FailedRules, ",") {
			if !strings.Contains(r.stdout, `"rule_id": "`+id+`"`) || !strings.Contains(r.stderr, "FAIL "+id+":") {
				t.Fatalf("%s: rule %s is not named on stdout and stderr", in, id)
			}
		}
	}
}

func TestTheV2VerdictCarriesTheDataActionsAndTheACLHop(t *testing.T) {
	r := v2Run(t, "terraform", "passing")
	var v struct {
		Findings []struct {
			Kind, Subject, Action, Result string
			Evidence                      []string
		}
	}
	if err := json.Unmarshal([]byte(r.stdout), &v); err != nil {
		t.Fatal(err)
	}
	allowed := map[string]bool{}
	var path []string
	for _, f := range v.Findings {
		if f.Kind == "identity" && f.Result == "allow" && f.Subject == "arn:aws:iam::"+account+":role/app" {
			allowed[f.Action] = true
		}
		if f.Kind == "path" && f.Result == "reachable" {
			path = f.Evidence
		}
	}
	for _, a := range []string{"s3:GetObject", "kms:Decrypt", "secretsmanager:GetSecretValue", "dynamodb:GetItem"} {
		if !allowed[a] {
			t.Errorf("no allow for %s", a)
		}
	}
	if !strings.Contains(strings.Join(path, " "), "network-acl:") {
		t.Errorf("the reachable path does not name the network ACL: %v", path)
	}
}

func TestAV2PlanThatIsNotJSONExitsTwo(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "plan.json")
	if err := os.WriteFile(p, []byte("this is not a plan"), 0o644); err != nil {
		t.Fatal(err)
	}
	if r := sightline(t, "review", p, "--rules", v2RulesFile); r.code != 2 || r.stdout != "" {
		t.Fatalf("exit %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
	}
	bad := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(bad, []byte("nope"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, flag := range []string{"--session-policy", "--rcp"} {
		if r := sightline(t, "review", fx("v2/passing/plan.json"), "--rules", v2RulesFile, flag, bad); r.code != 2 || r.stdout != "" {
			t.Fatalf("%s: exit %d stdout %q", flag, r.code, r.stdout)
		}
		if r := sightline(t, "review", fx("v2/passing/plan.json"), "--rules", v2RulesFile, flag, filepath.Join(dir, "missing.json")); r.code != 2 {
			t.Fatalf("%s missing: exit %d", flag, r.code)
		}
	}
}

func TestV1VerdictsDidNotMove(t *testing.T) {
	if r := sightline(t, "review", fx("passing", "plan.json"), "--rules", rulesFile); r.code != 0 {
		t.Fatalf("v1 passing: exit %d\n%s", r.code, r.stderr)
	}
	r := sightline(t, "review", fx("failing", "plan.json"), "--rules", rulesFile)
	if r.code != 1 || strings.Join(sorted(failedRules(t, r)), ",") != "app-reads,no-cross-account,no-public-data" {
		t.Fatalf("v1 failing: exit %d, failed %v", r.code, failedRules(t, r))
	}
	// The v1 rule file on a v2 plan gives the v1 answer: the new resources add findings, not failures.
	if r := sightline(t, "review", fx("v2/passing/plan.json"), "--rules", rulesFile); r.code != 0 {
		t.Fatalf("v1 rules on the passing v2 plan: exit %d\n%s", r.code, r.stderr)
	}
}

func TestAV2ReviewMakesNoAWSCallWithNoCredentials(t *testing.T) {
	// sightline() runs with a clean environment: no AWS credentials, profile, or proxy. The binary
	// links no AWS SDK and no network package (TestNeitherRunMakesAnAWSCall), so the v2 run cannot
	// reach Organizations or anything else.
	r := v2Run(t, "terraform", "passing", "--session-policy", fx("session", "allow-data.json"), "--rcp", fx("rcp", "deny-data.json"))
	if r.code != 0 && r.code != 1 {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	for _, banned := range []string{"AWS_", "organizations", "Organizations", "http://", "https://"} {
		if strings.Contains(r.stderr, banned) {
			t.Fatalf("stderr mentions %q:\n%s", banned, r.stderr)
		}
	}
}
