package action

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const root = "../.."

func load(t *testing.T, rel string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := yaml.Unmarshal(raw, &m); err != nil {
		t.Fatalf("%s: %v", rel, err)
	}
	return m
}

func text(t *testing.T, rel string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func get(m map[string]any, keys ...string) any {
	var cur any = m
	for _, k := range keys {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = mm[k]
	}
	return cur
}

func steps(t *testing.T, m map[string]any, keys ...string) []map[string]any {
	t.Helper()
	l, ok := get(m, keys...).([]any)
	if !ok {
		t.Fatalf("no steps at %v", keys)
	}
	var out []map[string]any
	for _, s := range l {
		out = append(out, s.(map[string]any))
	}
	return out
}

func TestActionIsACompositeWithTheDocumentedInputs(t *testing.T) {
	a := load(t, "action.yml")
	if get(a, "runs", "using") != "composite" {
		t.Fatalf("using = %v", get(a, "runs", "using"))
	}
	in := get(a, "inputs").(map[string]any)
	for _, name := range []string{"version", "plan", "rules"} {
		if get(in, name, "required") != true {
			t.Errorf("input %s must be required", name)
		}
	}
	for _, name := range []string{"scp", "session-policy", "rcp", "template", "account-id", "region"} {
		if _, ok := in[name]; !ok {
			t.Errorf("missing input %s", name)
		}
		if get(in, name, "required") == true {
			t.Errorf("input %s must be optional", name)
		}
	}
}

func TestActionInstallsAReleasedBinaryByVersionAndDoesNotBuild(t *testing.T) {
	raw := text(t, "action.yml")
	for _, banned := range []string{"go build", "go install", "go run", "go get", "actions/setup-go", "git clone", "make "} {
		if strings.Contains(raw, banned) {
			t.Errorf("the action must not build the binary: found %q", banned)
		}
	}
	for _, want := range []string{
		"releases/download/${SIGHTLINE_VERSION}",
		"${name}_${SIGHTLINE_VERSION}_${os}_${arch}.tar.gz",
		"checksums.txt",
		"shasum -a 256 -c",
		`^v[0-9]+\.[0-9]+\.[0-9]+$`,
		"--proto '=https'",
	} {
		if !strings.Contains(raw, want) {
			t.Errorf("action.yml does not contain %q", want)
		}
	}
	// The checksum is verified before the archive is unpacked.
	if strings.Index(raw, "shasum -a 256 -c") > strings.Index(raw, "tar -xzf") {
		t.Error("the archive is unpacked before its checksum is verified")
	}
}

func TestActionUsesNoCredentialsAndNoScriptInjection(t *testing.T) {
	a := load(t, "action.yml")
	raw := text(t, "action.yml")
	for _, banned := range []string{"secrets.", "AWS_ACCESS_KEY", "AWS_SECRET", "AWS_SESSION", "aws-actions", "configure-aws", "role-to-assume", "id-token", "GITHUB_TOKEN", "github.token"} {
		if strings.Contains(raw, banned) {
			t.Errorf("the action must not touch credentials: found %q", banned)
		}
	}
	expr := regexp.MustCompile(`\$\{\{`)
	for _, s := range steps(t, a, "runs", "steps") {
		run, _ := s["run"].(string)
		if expr.MatchString(run) {
			t.Errorf("step %q puts a ${{ }} expression in a script; pass it through env", s["name"])
		}
		if s["shell"] != "bash" {
			t.Errorf("step %q must set shell: bash", s["name"])
		}
	}
}

func TestActionFailsTheCheckOnExitOneAndTwo(t *testing.T) {
	raw := text(t, "action.yml")
	for _, want := range []string{`"$cmd" "${args[@]}" > "$verdict" || status=$?`, `trap 'rm -f "$verdict"' EXIT`, `exit "$status"`, "1)\n", "2) echo"} {
		if !strings.Contains(raw, want) {
			t.Errorf("action.yml does not contain %q", want)
		}
	}
	// No path swallows a failure.
	for _, banned := range []string{"continue-on-error", "|| true", "|| :"} {
		if strings.Contains(raw, banned) {
			t.Errorf("found %q: a failing review must fail the check", banned)
		}
	}
}

func TestCIWorkflowRunsOnPullRequestsWithReadOnlyPermissions(t *testing.T) {
	w := load(t, ".github/workflows/ci.yml")
	on := get(w, "on").(map[string]any)
	if _, ok := on["pull_request"]; !ok {
		t.Error("ci must run on pull_request")
	}
	if get(w, "permissions", "contents") != "read" {
		t.Error("ci must have read-only contents permission")
	}
	raw := text(t, ".github/workflows/ci.yml")
	for _, want := range []string{"go vet ./...", "go test -race ./...", "go mod tidy -diff", "npm test", "gofmt -l"} {
		if !strings.Contains(raw, want) {
			t.Errorf("ci does not run %q", want)
		}
	}
	for _, banned := range []string{"secrets.", "AWS_", "configure-aws"} {
		if strings.Contains(raw, banned) {
			t.Errorf("ci must not use credentials: found %q", banned)
		}
	}
}

func TestReleaseWorkflowBuildsFromATagWithChecksums(t *testing.T) {
	w := load(t, ".github/workflows/release.yml")
	on := get(w, "on").(map[string]any)
	if _, ok := on["push"]; !ok || get(on, "push", "tags") == nil {
		t.Error("release must run on a pushed tag")
	}
	if _, ok := on["pull_request"]; ok {
		t.Error("release must not run on pull requests")
	}
	if get(w, "permissions", "contents") != "read" {
		t.Error("the workflow default must be read-only")
	}
	if get(w, "jobs", "release", "permissions", "contents") != "write" {
		t.Error("only the release job may write contents")
	}
	raw := text(t, ".github/workflows/release.yml")
	for _, want := range []string{"CGO_ENABLED=0", "sha256sum", "checksums.txt", "sightline_${TAG}_${os}_${arch}.tar.gz", "linux/amd64", "darwin/arm64"} {
		if !strings.Contains(raw, want) {
			t.Errorf("release does not contain %q", want)
		}
	}
	// The asset names the action downloads are the names the release publishes: the default build and the live build.
	if !strings.Contains(text(t, "action.yml"), "${name}_${SIGHTLINE_VERSION}_${os}_${arch}.tar.gz") ||
		!strings.Contains(text(t, "action.yml"), "name=sightline-live") ||
		!strings.Contains(raw, "sightline-live_${TAG}_${os}_${arch}.tar.gz") {
		t.Error("action and release disagree on the asset names")
	}
	for _, s := range steps(t, w, "jobs", "release", "steps") {
		if run, _ := s["run"].(string); strings.Contains(run, "${{") {
			t.Errorf("step %v puts an expression in a script", s["name"])
		}
	}
}

func TestReadmeShowsTheWorkflowAndTheThreeExitCodes(t *testing.T) {
	r := text(t, "README.md")
	for _, want := range []string{
		"uses: gutehall/Sightline@",
		"pull_request",
		"actions/checkout",
		"permissions:",
		"contents: read",
		"| 0 |", "| 1 |", "| 2 |",
	} {
		if !strings.Contains(r, want) {
			t.Errorf("README does not contain %q", want)
		}
	}
	if strings.Contains(r, "secrets.") || strings.Contains(strings.ToLower(r), "aws_access_key") {
		t.Error("the README workflow must not use credentials")
	}
}

// ---- run the action's scripts for real, without the network ----

func script(t *testing.T, name string) string {
	t.Helper()
	for _, s := range steps(t, load(t, "action.yml"), "runs", "steps") {
		if s["name"] == name {
			return s["run"].(string)
		}
	}
	t.Fatalf("no step %q", name)
	return ""
}

func runScript(t *testing.T, body string, env map[string]string, path string) (int, string) {
	t.Helper()
	// GitHub runs a composite step with `bash -e -o pipefail`, so a step that returns non-zero stops here too.
	cmd := exec.Command("bash", "-e", "-o", "pipefail", "-c", body)
	cmd.Env = []string{"PATH=" + path + ":/usr/bin:/bin", "HOME=" + t.TempDir()}
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	out, err := cmd.CombinedOutput()
	code := 0
	if err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatal(err)
		}
		code = ee.ExitCode()
	}
	return code, string(out)
}

func fakeSightline(t *testing.T, exit int) (dir, argsFile string) {
	t.Helper()
	dir = t.TempDir()
	argsFile = filepath.Join(dir, "args")
	body := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + argsFile + "\nexit " + strconv.Itoa(exit) + "\n"
	if err := os.WriteFile(filepath.Join(dir, "sightline"), []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return dir, argsFile
}

func TestReviewStepPassesTheInputsAndKeepsTheExitCode(t *testing.T) {
	run := script(t, "Review")
	for _, c := range []struct {
		exit int
		msg  string
	}{
		{0, ""},
		{1, "one or more rules failed"},
		{2, "could not run"},
		{3, "unexpected status 3"},
	} {
		dir, argsFile := fakeSightline(t, c.exit)
		ghOut := filepath.Join(t.TempDir(), "output")
		code, out := runScript(t, run, map[string]string{
			"GITHUB_OUTPUT":  ghOut,
			"SIGHTLINE_PLAN": "infra/plan.json", "SIGHTLINE_RULES": "infra/rules.yaml",
			"SIGHTLINE_SCP": "scp.json", "SIGHTLINE_TEMPLATE": "", "SIGHTLINE_ACCOUNT_ID": "111111111111", "SIGHTLINE_REGION": "", "SIGHTLINE_LIVE": "false",
		}, dir)
		if code != c.exit {
			t.Fatalf("sightline exit %d: step exit %d\n%s", c.exit, code, out)
		}
		if c.msg != "" && !strings.Contains(out, "::error::") || !strings.Contains(out, c.msg) {
			t.Fatalf("exit %d: output %q lacks %q", c.exit, out, c.msg)
		}
		if o, _ := os.ReadFile(ghOut); strings.TrimSpace(string(o)) != "exit-code="+strconv.Itoa(c.exit) {
			t.Fatalf("exit %d: the exit-code output is %q", c.exit, o)
		}
		raw, _ := os.ReadFile(argsFile)
		got := strings.Fields(string(raw))
		want := []string{"review", "infra/plan.json", "--rules", "infra/rules.yaml", "--scp", "scp.json", "--account-id", "111111111111"}
		if strings.Join(got, " ") != strings.Join(want, " ") {
			t.Fatalf("args = %v, want %v", got, want)
		}
	}
}

func TestReviewStepDoesNotLetInputsInjectCommands(t *testing.T) {
	dir, argsFile := fakeSightline(t, 0)
	marker := filepath.Join(t.TempDir(), "pwned")
	evil := "plan.json; touch " + marker + " #"
	code, out := runScript(t, script(t, "Review"), map[string]string{
		"GITHUB_OUTPUT":  filepath.Join(t.TempDir(), "output"),
		"SIGHTLINE_PLAN": evil, "SIGHTLINE_RULES": "r.yaml", "SIGHTLINE_SCP": "", "SIGHTLINE_TEMPLATE": "", "SIGHTLINE_ACCOUNT_ID": "", "SIGHTLINE_REGION": "", "SIGHTLINE_LIVE": "false",
	}, dir)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("an input ran as a command")
	}
	raw, _ := os.ReadFile(argsFile)
	if !strings.Contains(string(raw), evil) {
		t.Fatalf("the input was not passed through as one argument: %q", raw)
	}
}

func TestInstallStepRejectsBadVersionsAndPlatformsBeforeAnyDownload(t *testing.T) {
	run := script(t, "Install Sightline")
	// No curl on PATH: if the script reached the download it would fail with a different message.
	empty := t.TempDir()
	for name, env := range map[string]map[string]string{
		"not a version":       {"SIGHTLINE_VERSION": "latest", "SIGHTLINE_RUNNER_OS": "Linux", "SIGHTLINE_RUNNER_ARCH": "X64"},
		"path in the version": {"SIGHTLINE_VERSION": "v1.2.3/../../evil", "SIGHTLINE_RUNNER_OS": "Linux", "SIGHTLINE_RUNNER_ARCH": "X64"},
		"branch name":         {"SIGHTLINE_VERSION": "main", "SIGHTLINE_RUNNER_OS": "Linux", "SIGHTLINE_RUNNER_ARCH": "X64"},
		"prerelease suffix":   {"SIGHTLINE_VERSION": "v1.2.3-rc1", "SIGHTLINE_RUNNER_OS": "Linux", "SIGHTLINE_RUNNER_ARCH": "X64"},
		"unsupported os":      {"SIGHTLINE_VERSION": "v1.2.3", "SIGHTLINE_RUNNER_OS": "Windows", "SIGHTLINE_RUNNER_ARCH": "X64"},
		"unsupported arch":    {"SIGHTLINE_VERSION": "v1.2.3", "SIGHTLINE_RUNNER_OS": "Linux", "SIGHTLINE_RUNNER_ARCH": "ARM"},
	} {
		env["SIGHTLINE_TEMP"] = t.TempDir()
		env["SIGHTLINE_TOKEN"] = ""
		env["SIGHTLINE_LIVE"] = "false"
		env["GITHUB_PATH"] = filepath.Join(t.TempDir(), "path")
		code, out := runScript(t, run, env, empty)
		if code != 2 || !strings.Contains(out, "::error::") || strings.Contains(out, "curl") {
			t.Errorf("%s: exit %d\n%s", name, code, out)
		}
	}
}

func TestInstallStepVerifiesTheChecksumBeforeUnpacking(t *testing.T) {
	// A fake curl serves a tarball and a checksums file that do not match. The step must fail
	// on the checksum and never unpack or add anything to PATH.
	bin := t.TempDir()
	serve := `#!/bin/sh
out=""; url=""
while [ $# -gt 0 ]; do
  case "$1" in -o) out="$2"; shift 2 ;; http*) url="$1"; shift ;; *) shift ;; esac
done
case "$url" in
  */checksums.txt) echo "0000000000000000000000000000000000000000000000000000000000000000  sightline_v1.2.3_linux_amd64.tar.gz" > "$out" ;;
  *.tar.gz) echo "not really a tarball" > "$out" ;;
esac
`
	if err := os.WriteFile(filepath.Join(bin, "curl"), []byte(serve), 0o755); err != nil {
		t.Fatal(err)
	}
	ghPath := filepath.Join(t.TempDir(), "path")
	code, out := runScript(t, script(t, "Install Sightline"), map[string]string{
		"SIGHTLINE_VERSION": "v1.2.3", "SIGHTLINE_RUNNER_OS": "Linux", "SIGHTLINE_RUNNER_ARCH": "X64",
		"SIGHTLINE_TEMP": t.TempDir(), "GITHUB_PATH": ghPath, "SIGHTLINE_TOKEN": "", "SIGHTLINE_LIVE": "false",
	}, bin)
	if code == 0 {
		t.Fatalf("a download with a bad checksum was accepted:\n%s", out)
	}
	if _, err := os.Stat(ghPath); err == nil {
		t.Fatal("the binary was added to PATH despite a bad checksum")
	}
}

func TestAcceptanceWorkflowChecksBothFixturesAgainstAReleasedBinary(t *testing.T) {
	w := load(t, ".github/workflows/acceptance.yml")
	on := get(w, "on").(map[string]any)
	if _, ok := on["workflow_dispatch"]; !ok {
		t.Error("acceptance must be runnable by hand for a released version")
	}
	if _, ok := on["workflow_run"]; !ok {
		t.Error("acceptance must run after a release")
	}
	if _, ok := on["pull_request"]; ok {
		t.Error("acceptance needs a published release, so it must not run on pull requests")
	}
	if get(w, "permissions", "contents") != "read" {
		t.Error("acceptance must be read-only")
	}
	jobs := get(w, "jobs").(map[string]any)
	expectFail := map[string]string{
		"passing-fixture-passes":  "",
		"failing-fixture-fails":   "test/fixtures/failing/plan.json",
		"failing-cdk-synth-fails": "test/fixtures/cdk/failing",
		"broken-plan-fails":       "broken.json",
	}
	// The v2 jobs run after a release, or by hand with include-v2.
	v2Jobs := map[string]string{
		"v2-passing-fixture-passes":   "",
		"v2-failing-fixture-fails":    "test/fixtures/v2/failing/plan.json",
		"v2-failing-cdk-synth-fails":  "test/fixtures/v2/cdk/failing",
		"v2-failing-change-set-fails": "test/fixtures/v2/cloudformation/failing/changeset.json",
	}
	for name, plan := range v2Jobs {
		expectFail[name] = plan
	}
	for name, plan := range expectFail {
		job, ok := jobs[name]
		if !ok {
			t.Errorf("missing job %s", name)
			continue
		}
		var review map[string]any
		for _, s := range steps(t, map[string]any{"s": job}, "s", "steps") {
			if s["uses"] == "./" {
				review = s
			}
		}
		if review == nil {
			t.Errorf("%s does not run the action", name)
			continue
		}
		with := review["with"].(map[string]any)
		if !strings.Contains(with["version"].(string), "inputs.version") {
			t.Errorf("%s does not take the released version as an input", name)
		}
		if plan != "" && !strings.Contains(with["plan"].(string), plan) {
			t.Errorf("%s reviews %v, want %s", name, with["plan"], plan)
		}
		failing := plan != ""
		if failing {
			if review["continue-on-error"] != true {
				t.Errorf("%s must continue on error so the job can assert the failure", name)
			}
			if !strings.Contains(text(t, ".github/workflows/acceptance.yml"), `test "$EXIT_CODE" =`) {
				t.Error("no assertion on the exact exit code")
			}
		} else if review["continue-on-error"] != nil {
			t.Errorf("%s must not tolerate a failure", name)
		}
	}
	raw := text(t, ".github/workflows/acceptance.yml")
	for _, banned := range []string{"secrets.", "AWS_", "go build", "id-token"} {
		if strings.Contains(raw, banned) {
			t.Errorf("acceptance must not use %q", banned)
		}
	}
}

func TestEveryThirdPartyActionIsPinnedToACommit(t *testing.T) {
	pinned := regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$`)
	files, err := filepath.Glob(filepath.Join(root, ".github", "workflows", "*.yml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no workflows: %v", err)
	}
	for _, f := range files {
		w := load(t, filepath.Join(".github", "workflows", filepath.Base(f)))
		for name, job := range get(w, "jobs").(map[string]any) {
			for _, s := range steps(t, map[string]any{"j": job}, "j", "steps") {
				use, _ := s["uses"].(string)
				if use == "" || use == "./" {
					continue
				}
				if !pinned.MatchString(use) {
					t.Errorf("%s job %s: %q is not pinned to a full commit SHA", filepath.Base(f), name, use)
				}
			}
		}
	}
}

func TestAcceptanceAfterAReleaseOnlyRunsForThisRepositorysOwnTagPush(t *testing.T) {
	raw := text(t, ".github/workflows/acceptance.yml")
	for _, want := range []string{
		"github.event.workflow_run.event == 'push'",
		"github.event.workflow_run.head_repository.full_name == github.repository",
	} {
		if strings.Count(raw, want) != 9 {
			t.Errorf("every job must require %q", want)
		}
	}
}

func TestAcceptanceJobsAssertTheExactExitCodeNotJustAFailure(t *testing.T) {
	raw := text(t, ".github/workflows/acceptance.yml")
	if strings.Contains(raw, "OUTCOME") {
		t.Error("asserting only that the step failed also passes when the binary could not be installed")
	}
	for want, n := range map[string]int{`test "$EXIT_CODE" = 1`: 5, `test "$EXIT_CODE" = 2`: 1} {
		if strings.Count(raw, want) != n {
			t.Errorf("want %d x %q", n, want)
		}
	}
	if strings.Count(raw, "token: ${{ github.token }}") != 9 {
		t.Error("every acceptance job must pass the workflow's own token so a private release can be downloaded")
	}
}

func TestInstallStepUsesTheTokenOnlyForTheDownloadAndOnlyWhenGiven(t *testing.T) {
	bin := t.TempDir()
	calls := filepath.Join(bin, "calls")
	// A fake gh that records how it was called and serves a tarball whose checksum is wrong.
	gh := "#!/bin/sh\nprintf '%s|GH_TOKEN=%s\\n' \"$*\" \"$GH_TOKEN\" >> " + calls + "\nd=\"\"\nwhile [ $# -gt 0 ]; do case \"$1\" in --dir) d=\"$2\"; shift 2;; *) shift;; esac; done\n" +
		"echo x > \"$d/sightline_v1.2.3_linux_amd64.tar.gz\"\necho '0000000000000000000000000000000000000000000000000000000000000000  sightline_v1.2.3_linux_amd64.tar.gz' > \"$d/checksums.txt\"\n"
	curl := "#!/bin/sh\necho curl-was-called >> " + calls + "\nexit 22\n"
	for name, body := range map[string]string{"gh": gh, "curl": curl} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	env := func(token string) map[string]string {
		return map[string]string{"SIGHTLINE_VERSION": "v1.2.3", "SIGHTLINE_RUNNER_OS": "Linux", "SIGHTLINE_RUNNER_ARCH": "X64",
			"SIGHTLINE_TEMP": t.TempDir(), "GITHUB_PATH": filepath.Join(t.TempDir(), "path"), "SIGHTLINE_TOKEN": token, "SIGHTLINE_LIVE": "false"}
	}
	// With a token: gh downloads, curl is never used, and the bad checksum still stops the install.
	code, out := runScript(t, script(t, "Install Sightline"), env("tok123"), bin)
	rec, _ := os.ReadFile(calls)
	if code == 0 || strings.Contains(string(rec), "curl-was-called") || !strings.Contains(string(rec), "release download v1.2.3 --repo gutehall/Sightline") || !strings.Contains(string(rec), "GH_TOKEN=tok123") {
		t.Fatalf("exit %d\ncalls: %s\n%s", code, rec, out)
	}
	if strings.Contains(out, "tok123") {
		t.Fatal("the token was printed")
	}
	// Without a token: curl, never gh.
	os.Remove(calls)
	runScript(t, script(t, "Install Sightline"), env(""), bin)
	rec, _ = os.ReadFile(calls)
	if !strings.Contains(string(rec), "curl-was-called") || strings.Contains(string(rec), "release download") {
		t.Fatalf("calls: %s", rec)
	}
}

func TestV2AcceptanceJobsNeedAV2ReleaseAndAreOptInByHand(t *testing.T) {
	w := load(t, ".github/workflows/acceptance.yml")
	in := get(w, "on", "workflow_dispatch", "inputs").(map[string]any)
	if get(in, "include-v2", "required") == true || get(in, "include-v2", "default") != "false" {
		t.Error("include-v2 must be optional and off by default: the release being tested may predate v2")
	}
	if get(in, "include-live", "required") == true || get(in, "include-live", "default") != "false" {
		t.Error("include-live must be optional and off by default: the release being tested may predate the live build")
	}
	jobs := get(w, "jobs").(map[string]any)
	for name, job := range jobs {
		cond, _ := get(map[string]any{"j": job}, "j", "if").(string)
		isV2 := strings.HasPrefix(name, "v2-")
		isLive := strings.HasPrefix(name, "live-")
		if isV2 != strings.Contains(cond, "include-v2") {
			t.Errorf("%s: the include-v2 condition belongs on exactly the v2 jobs", name)
		}
		if isLive != strings.Contains(cond, "include-live") {
			t.Errorf("%s: the include-live condition belongs on exactly the live job", name)
		}
		if isV2 && strings.Contains(cond, "workflow_dispatch'  ||") {
			t.Errorf("%s runs on every dispatch", name)
		}
	}
	// A v2 failing job is told apart from a v2 install failure by its exact exit code.
	raw := text(t, ".github/workflows/acceptance.yml")
	for _, want := range []string{"test/fixtures/v2/failing/plan.json", "test/fixtures/v2/cdk/failing", "test/fixtures/v2/cloudformation/failing/changeset.json", "architect-v2.json"} {
		if !strings.Contains(raw, want) {
			t.Errorf("acceptance does not reference %s", want)
		}
	}
}

func TestTheLiveInputInstallsTheLiveAssetAndPassesTheFlag(t *testing.T) {
	// Install: the live asset is named, and with live the binary extracted is sightline-live.
	bin := t.TempDir()
	calls := filepath.Join(bin, "calls")
	curl := "#!/bin/sh\nout=\"\"; url=\"\"\nwhile [ $# -gt 0 ]; do case \"$1\" in -o) out=\"$2\"; shift 2 ;; http*) url=\"$1\"; shift ;; *) shift ;; esac; done\necho \"$url\" >> " + calls + "\ncase \"$url\" in */checksums.txt) echo '0000000000000000000000000000000000000000000000000000000000000000  x' > \"$out\" ;; *) echo x > \"$out\" ;; esac\n"
	if err := os.WriteFile(filepath.Join(bin, "curl"), []byte(curl), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ live, asset string }{{"true", "sightline-live_v1.2.3_linux_amd64.tar.gz"}, {"false", "sightline_v1.2.3_linux_amd64.tar.gz"}} {
		os.Remove(calls)
		runScript(t, script(t, "Install Sightline"), map[string]string{"SIGHTLINE_VERSION": "v1.2.3", "SIGHTLINE_RUNNER_OS": "Linux", "SIGHTLINE_RUNNER_ARCH": "X64",
			"SIGHTLINE_TEMP": t.TempDir(), "GITHUB_PATH": filepath.Join(t.TempDir(), "path"), "SIGHTLINE_TOKEN": "", "SIGHTLINE_LIVE": c.live}, bin)
		rec, _ := os.ReadFile(calls)
		if !strings.Contains(string(rec), "/releases/download/v1.2.3/"+c.asset) {
			t.Errorf("live=%s: downloads %q, want %s", c.live, rec, c.asset)
		}
	}
	// Review: live runs sightline-live with --live; otherwise sightline without it.
	for _, c := range []struct{ live, name string }{{"true", "sightline-live"}, {"false", "sightline"}} {
		dir := t.TempDir()
		argsFile := filepath.Join(dir, "args")
		if err := os.WriteFile(filepath.Join(dir, c.name), []byte("#!/bin/sh\nprintf '%s\\n' \"$@\" > "+argsFile+"\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		code, out := runScript(t, script(t, "Review"), map[string]string{"GITHUB_OUTPUT": filepath.Join(t.TempDir(), "o"), "SIGHTLINE_PLAN": "p.json", "SIGHTLINE_RULES": "r.yaml",
			"SIGHTLINE_SCP": "", "SIGHTLINE_TEMPLATE": "", "SIGHTLINE_ACCOUNT_ID": "", "SIGHTLINE_REGION": "", "SIGHTLINE_LIVE": c.live}, dir)
		raw, _ := os.ReadFile(argsFile)
		hasFlag := strings.Contains(string(raw), "--live")
		if code != 0 || hasFlag != (c.live == "true") {
			t.Errorf("live=%s: exit %d, args %q, output %s", c.live, code, raw, out)
		}
	}
}

func TestTheActionStillUsesNoCredentialsWithTheLiveInput(t *testing.T) {
	a := load(t, "action.yml")
	if get(a, "inputs", "live", "default") != "false" || get(a, "inputs", "live", "required") == true {
		t.Error("live must be optional and off by default")
	}
	desc := get(a, "inputs", "live", "description").(string)
	for _, want := range []string{"sends resource ids", "plan file is not uploaded", "does not handle"} {
		if !strings.Contains(desc, want) {
			t.Errorf("the live input does not say %q", want)
		}
	}
}

func TestReadmeStatesWhatTheLiveFlagSends(t *testing.T) {
	r := text(t, "README.md")
	for _, want := range []string{
		"`--live` sends resource ids to the AWS API",
		"The plan file is still not uploaded",
		"separate binary",
		"Off unless you ask",
		"Read-only",
	} {
		if !strings.Contains(r, want) {
			t.Errorf("README does not contain %q", want)
		}
	}
	if strings.Contains(text(t, "docs/review-boundary.md"), "out of v1 and lives in the later project") {
		t.Error("the boundary doc still says the live read is out of scope")
	}
}

func TestReviewStepPassesTheSessionPolicyAndTheRCPOnlyWhenSet(t *testing.T) {
	run := script(t, "Review")
	env := func(session, rcp string) map[string]string {
		return map[string]string{
			"GITHUB_OUTPUT":  filepath.Join(t.TempDir(), "output"),
			"SIGHTLINE_PLAN": "plan.json", "SIGHTLINE_RULES": "r.yaml", "SIGHTLINE_SCP": "", "SIGHTLINE_TEMPLATE": "", "SIGHTLINE_ACCOUNT_ID": "", "SIGHTLINE_REGION": "", "SIGHTLINE_LIVE": "false",
			"SIGHTLINE_SESSION_POLICY": session, "SIGHTLINE_RCP": rcp,
		}
	}
	for name, c := range map[string]struct {
		session, rcp string
		want         string
	}{
		"neither":      {"", "", "review plan.json --rules r.yaml"},
		"both":         {"s.json", "rcp.json", "review plan.json --rules r.yaml --session-policy s.json --rcp rcp.json"},
		"session only": {"s.json", "", "review plan.json --rules r.yaml --session-policy s.json"},
		"rcp only":     {"", "rcp.json", "review plan.json --rules r.yaml --rcp rcp.json"},
	} {
		dir, argsFile := fakeSightline(t, 0)
		if code, out := runScript(t, run, env(c.session, c.rcp), dir); code != 0 {
			t.Fatalf("%s: exit %d: %s", name, code, out)
		}
		raw, _ := os.ReadFile(argsFile)
		if got := strings.Join(strings.Fields(string(raw)), " "); got != c.want {
			t.Errorf("%s: args = %q, want %q", name, got, c.want)
		}
	}
	// A missing file is the CLI's exit 2, and the step keeps it and fails the check.
	dir, _ := fakeSightline(t, 2)
	if code, out := runScript(t, run, env("missing.json", ""), dir); code != 2 || !strings.Contains(out, "could not run") {
		t.Fatalf("exit %d: %s", code, out)
	}
}

// fakeSightlineVerdict is a sightline that prints a verdict on stdout and exits with exit.
func fakeSightlineVerdict(t *testing.T, exit int, verdict string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "verdict.json"), []byte(verdict), 0o644); err != nil {
		t.Fatal(err)
	}
	body := "#!/bin/sh\ncat " + filepath.Join(dir, "verdict.json") + "\nexit " + strconv.Itoa(exit) + "\n"
	if err := os.WriteFile(filepath.Join(dir, "sightline"), []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestReviewStepAnnotatesEachFailedRuleAndKeepsStdoutTheVerdict(t *testing.T) {
	jq, err := exec.LookPath("jq")
	if err != nil {
		t.Skip("jq is not installed; GitHub-hosted runners have it")
	}
	run := script(t, "Review")
	verdict := `{"version":1,"findings":[
	  {"id":"path:a:reach-s3:s3","kind":"path","subject":"a","action":"reach-s3","resource":"s3","result":"unreachable","evidence":["missing:route"]},
	  {"id":"rule:r1:a","kind":"rule","rule_id":"r1","subject":"aws_subnet.a","action":"reach-s3","resource":"bucket-b","result":"unknown","evidence":["unknown:100% of it","second line\nhere"]},
	  {"id":"rule:r2:b","kind":"rule","rule_id":"r2","subject":"role-x","action":"s3:GetObject","resource":"bucket-b","result":"deny","evidence":["identity:implicit-deny"]},
	  {"id":"rule:r3:c","kind":"rule","rule_id":"r3","subject":"c","action":"a","resource":"r","result":"allow","evidence":["ok"]}]}`
	env := map[string]string{
		"GITHUB_OUTPUT":  filepath.Join(t.TempDir(), "output"),
		"SIGHTLINE_PLAN": "plan.json", "SIGHTLINE_RULES": "r.yaml", "SIGHTLINE_SCP": "", "SIGHTLINE_TEMPLATE": "", "SIGHTLINE_ACCOUNT_ID": "", "SIGHTLINE_REGION": "", "SIGHTLINE_LIVE": "false",
	}
	dir := fakeSightlineVerdict(t, 1, verdict)
	code, out := runScript(t, run, env, dir+":"+filepath.Dir(jq))
	if code != 1 {
		t.Fatalf("exit %d: %s", code, out)
	}
	var annotations []string
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "::error::rule ") {
			annotations = append(annotations, l)
		}
	}
	want := []string{
		"::error::rule r1 failed: subject aws_subnet.a, action reach-s3, resource bucket-b, result unknown. Evidence: unknown:100%25 of it; second line%0Ahere",
		"::error::rule r2 failed: subject role-x, action s3:GetObject, resource bucket-b, result deny. Evidence: identity:implicit-deny",
	}
	if strings.Join(annotations, "\n") != strings.Join(want, "\n") {
		t.Fatalf("annotations:\n%s\nwant:\n%s", strings.Join(annotations, "\n"), strings.Join(want, "\n"))
	}
	if !strings.Contains(out, `"findings"`) || !strings.Contains(out, "Sightline review failed") {
		t.Fatalf("the verdict or the summary is missing: %s", out)
	}

	// A passing review emits no annotation, and the verdict is still printed.
	pass := fakeSightlineVerdict(t, 0, `{"version":1,"findings":[{"id":"rule:r:a","kind":"rule","rule_id":"r","subject":"a","action":"b","resource":"c","result":"allow","evidence":["ok"]}]}`)
	code, out = runScript(t, run, env, pass+":"+filepath.Dir(jq))
	if code != 0 || strings.Contains(out, "::error::") || !strings.Contains(out, `"findings"`) {
		t.Fatalf("exit %d: %s", code, out)
	}

	// An unreadable verdict is a warning, never a pass: the exit code is still 1.
	bad := fakeSightlineVerdict(t, 1, `not json`)
	code, out = runScript(t, run, env, bad+":"+filepath.Dir(jq))
	if code != 1 || !strings.Contains(out, "::warning::Sightline could not read the verdict") {
		t.Fatalf("exit %d: %s", code, out)
	}
}

func TestReviewStepStacksOneFlagPerLineOfEachPolicyInput(t *testing.T) {
	run := script(t, "Review")
	dir, argsFile := fakeSightline(t, 0)
	code, out := runScript(t, run, map[string]string{
		"GITHUB_OUTPUT":  filepath.Join(t.TempDir(), "output"),
		"SIGHTLINE_PLAN": "plan.json", "SIGHTLINE_RULES": "r.yaml", "SIGHTLINE_TEMPLATE": "", "SIGHTLINE_ACCOUNT_ID": "", "SIGHTLINE_REGION": "", "SIGHTLINE_LIVE": "false",
		"SIGHTLINE_SCP":            "scp/root.json\nscp/ou.json\n\nscp/account.json\n",
		"SIGHTLINE_RCP":            "rcp/one.json\nrcp/two.json",
		"SIGHTLINE_SESSION_POLICY": "app=session/app.json\narn:aws:iam::111111111111:role/job=session/job.json",
	}, dir)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	raw, _ := os.ReadFile(argsFile)
	want := []string{"review", "plan.json", "--rules", "r.yaml",
		"--scp", "scp/root.json", "--scp", "scp/ou.json", "--scp", "scp/account.json",
		"--session-policy", "app=session/app.json", "--session-policy", "arn:aws:iam::111111111111:role/job=session/job.json",
		"--rcp", "rcp/one.json", "--rcp", "rcp/two.json"}
	if got := strings.Split(strings.TrimSpace(string(raw)), "\n"); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("args = %v\nwant %v", got, want)
	}
	// A line is one argument: a value cannot add a flag or run a command.
	marker := filepath.Join(t.TempDir(), "pwned")
	dir, argsFile = fakeSightline(t, 0)
	evil := "a.json; touch " + marker + " #"
	if code, out := runScript(t, run, map[string]string{
		"GITHUB_OUTPUT":  filepath.Join(t.TempDir(), "output"),
		"SIGHTLINE_PLAN": "plan.json", "SIGHTLINE_RULES": "r.yaml", "SIGHTLINE_TEMPLATE": "", "SIGHTLINE_ACCOUNT_ID": "", "SIGHTLINE_REGION": "", "SIGHTLINE_LIVE": "false",
		"SIGHTLINE_SCP": evil,
	}, dir); code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("an input ran as a command")
	}
	raw, _ = os.ReadFile(argsFile)
	if !strings.Contains(string(raw), evil) {
		t.Fatalf("the value was not passed as one argument: %q", raw)
	}
}
