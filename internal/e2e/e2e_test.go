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
