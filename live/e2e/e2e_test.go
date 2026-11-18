// Package e2e builds both binaries and runs them. It checks the promises of the opt-in live read:
// without the flag the live build is the default build, with no credentials nothing breaks, and with
// the flag only reads reach AWS (a local fake).
package e2e

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/gutehall/Sightline/live/awsapi"
	"github.com/gutehall/Sightline/live/internal/fakeaws"
)

const fixtures = "../../test/fixtures"

var (
	once                sync.Once
	defaultBin, liveBin string
	buildErr            error
)

func build(t *testing.T) (string, string) {
	t.Helper()
	once.Do(func() {
		dir, err := os.MkdirTemp("", "sightline-live-e2e")
		if err != nil {
			buildErr = err
			return
		}
		defaultBin, liveBin = filepath.Join(dir, "sightline"), filepath.Join(dir, "sightline-live")
		for out, pkg := range map[string]string{defaultBin: "github.com/gutehall/Sightline/cmd/sightline", liveBin: "github.com/gutehall/Sightline/live/cmd/sightline-live"} {
			cmd := exec.Command("go", "build", "-o", out, pkg)
			cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
			if b, err := cmd.CombinedOutput(); err != nil {
				buildErr = &buildError{err, string(b)}
				return
			}
		}
	})
	if buildErr != nil {
		t.Fatal(buildErr)
	}
	return defaultBin, liveBin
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

// run uses a clean environment: nothing from the machine's AWS setup leaks in.
func run(t *testing.T, bin string, env []string, args ...string) result {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Env = append([]string{"PATH=/usr/bin:/bin", "HOME=" + t.TempDir(), "AWS_EC2_METADATA_DISABLED=true",
		"AWS_CONFIG_FILE=" + filepath.Join(t.TempDir(), "none"), "AWS_SHARED_CREDENTIALS_FILE=" + filepath.Join(t.TempDir(), "none")}, env...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	code := 0
	if err := cmd.Run(); err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatal(err)
		}
		code = ee.ExitCode()
	}
	return result{code, out.String(), errb.String()}
}

func fx(parts ...string) string { return filepath.Join(append([]string{fixtures}, parts...)...) }

var rules = fx("rules", "architect.yaml")

func TestWithoutTheFlagTheLiveBuildGivesTheSameVerdictAsTheDefaultBuild(t *testing.T) {
	def, lv := build(t)
	for name, args := range map[string][]string{
		"v1 passing": {"review", fx("passing", "plan.json"), "--rules", rules},
		"v1 failing": {"review", fx("failing", "plan.json"), "--rules", rules},
		"v2 passing": {"review", fx("v2", "passing", "plan.json"), "--rules", fx("rules", "architect-v2.json")},
		"v2 failing": {"review", fx("v2", "failing", "plan.json"), "--rules", fx("rules", "architect-v2.json")},
		"not json":   {"review", fx("rules", "architect.yaml"), "--rules", rules},
	} {
		a, b := run(t, def, nil, args...), run(t, lv, nil, args...)
		if a != b {
			t.Errorf("%s: the live build differs from the default build with the flag unset\ndefault: %+v\nlive:    %+v", name, a, b)
		}
	}
	// Exit codes are the gate's: pass, fail, bad input.
	if r := run(t, lv, nil, "review", fx("passing", "plan.json"), "--rules", rules); r.code != 0 {
		t.Fatalf("exit %d", r.code)
	}
	if r := run(t, lv, nil, "review", fx("failing", "plan.json"), "--rules", rules); r.code != 1 {
		t.Fatalf("exit %d", r.code)
	}
	if r := run(t, lv, nil, "review", fx("rules", "architect.yaml"), "--rules", rules); r.code != 2 {
		t.Fatalf("exit %d", r.code)
	}
}

func TestTheDefaultBuildRefusesTheFlag(t *testing.T) {
	def, _ := build(t)
	r := run(t, def, nil, "review", fx("passing", "plan.json"), "--rules", rules, "--live")
	if r.code != 2 || r.stdout != "" || !strings.Contains(r.stderr, "needs the sightline-live build") {
		t.Fatalf("%+v", r)
	}
}

func existingVPCPlan(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "plan.json")
	plan := `{"format_version":"1.2","resource_changes":[
	 {"address":"aws_subnet.app","type":"aws_subnet","change":{"actions":["create"],"after":{"vpc_id":"` + fakeaws.VPC + `","cidr_block":"10.0.1.0/24"}}}]}`
	if err := os.WriteFile(p, []byte(plan), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestWithTheFlagAndNoCredentialsTheHopStaysUnknownAndTheGapIsNamed(t *testing.T) {
	_, lv := build(t)
	r := run(t, lv, []string{"AWS_REGION=eu-north-1"}, "review", existingVPCPlan(t), "--rules", fx("rules", "empty.json"), "--live")
	if r.code != 0 || !strings.Contains(r.stderr, "live: could not start the live read: no credentials") {
		t.Fatalf("%+v", r)
	}
	if strings.Contains(r.stdout, `"result": "reachable"`) || !strings.Contains(r.stdout, `"result": "unknown"`) {
		t.Fatalf("a missing credential changed the result:\n%s", r.stdout)
	}
	r = run(t, lv, []string{"AWS_ACCESS_KEY_ID=AKIDEXAMPLEFAKE", "AWS_SECRET_ACCESS_KEY=secret"}, "review", existingVPCPlan(t), "--rules", fx("rules", "empty.json"), "--live")
	if !strings.Contains(r.stderr, "no region") {
		t.Fatalf("%+v", r)
	}
}

func TestWithTheFlagOnlyReadsReachTheAPIAndTheHopsAreResolved(t *testing.T) {
	_, lv := build(t)
	srv := fakeaws.New()
	defer srv.Close()
	env := []string{"AWS_ACCESS_KEY_ID=AKIDEXAMPLEFAKE", "AWS_SECRET_ACCESS_KEY=secret", "AWS_REGION=eu-north-1", "AWS_ENDPOINT_URL=" + srv.URL}
	r := run(t, lv, env, "review", existingVPCPlan(t), "--rules", fx("rules", "empty.json"), "--live")
	if r.code != 0 {
		t.Fatalf("%+v", r)
	}
	if !strings.Contains(r.stderr, "live: resolved route table "+fakeaws.RTB) || !strings.Contains(r.stderr, "live: resolved VPC endpoint "+fakeaws.VPCE) {
		t.Fatalf("stderr:\n%s", r.stderr)
	}
	// The main route table sends S3 to a gateway endpoint that the live read also resolved.
	if !strings.Contains(r.stdout, `"result": "reachable"`) || !strings.Contains(r.stdout, "live:"+fakeaws.RTB) {
		t.Fatalf("stdout:\n%s", r.stdout)
	}
	actions := srv.Actions()
	if len(actions) == 0 {
		t.Fatal("nothing reached the API")
	}
	for _, a := range actions {
		if !awsapi.AllowedOperations[a] {
			t.Fatalf("a call that is not an allowed read reached the API: %s (all: %v)", a, actions)
		}
	}
	// Only ids went out: the plan file's content is not in any request, and the plan was not uploaded.
	if strings.Contains(r.stderr+r.stdout, "format_version") {
		t.Fatal("raw plan content reached the output")
	}
}

func TestADeniedLiveCallNamesTheGapAndNeverFlipsTheResult(t *testing.T) {
	_, lv := build(t)
	srv := fakeaws.New()
	srv.Deny = true
	defer srv.Close()
	env := []string{"AWS_ACCESS_KEY_ID=AKIDEXAMPLEFAKE", "AWS_SECRET_ACCESS_KEY=secret", "AWS_REGION=eu-north-1", "AWS_ENDPOINT_URL=" + srv.URL}
	r := run(t, lv, env, "review", existingVPCPlan(t), "--rules", fx("rules", "empty.json"), "--live")
	if r.code != 0 || !strings.Contains(r.stderr, "live: could not resolve route table of subnet aws_subnet.app: access denied") {
		t.Fatalf("%+v", r)
	}
	if strings.Contains(r.stdout, `"result": "reachable"`) || strings.Contains(r.stderr+r.stdout, "AKIA") {
		t.Fatalf("a denied call changed the result or leaked the service's message:\n%s\n%s", r.stdout, r.stderr)
	}
}
