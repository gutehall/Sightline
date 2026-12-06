package cli

import (
	"bytes"
	"strings"
	"testing"
)

func run(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := Run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestHelpExitsZeroAndNamesReview(t *testing.T) {
	for _, flag := range []string{"--help", "-h", "help"} {
		code, out, _ := run(flag)
		if code != 0 {
			t.Fatalf("%s: exit %d, want 0", flag, code)
		}
		if !strings.Contains(out, "review") {
			t.Fatalf("%s: help does not name review:\n%s", flag, out)
		}
	}
}

func TestUnbuiltCommandExitsTwoAndSaysNotImplemented(t *testing.T) {
	commands = append(commands, command{name: "later", summary: "not built yet"})
	defer func() { commands = commands[:len(commands)-1] }()
	code, _, errout := run("later")
	if code != 2 {
		t.Fatalf("exit %d, want 2", code)
	}
	if !strings.Contains(errout, "not implemented") {
		t.Fatalf("stderr = %q, want 'not implemented'", errout)
	}
}

func TestUnknownCommandAndNoArgsExitTwo(t *testing.T) {
	if code, _, _ := run("nope"); code != 2 {
		t.Fatalf("unknown command: exit %d, want 2", code)
	}
	if code, _, _ := run(); code != 2 {
		t.Fatalf("no args: exit %d, want 2", code)
	}
}

func TestVersionCommandAndFlags(t *testing.T) {
	old := Version
	Version = "v1.2.3-test"
	defer func() { Version = old }()
	for _, arg := range []string{"version", "--version", "-v"} {
		code, out, errout := run(arg)
		if code != 0 || strings.TrimSpace(out) != "v1.2.3-test" || errout != "" {
			t.Errorf("%s: exit %d stdout %q stderr %q", arg, code, out, errout)
		}
	}
}

func TestReviewHelpNamesFormats(t *testing.T) {
	code, out, errout := run("review", "--help")
	if code != ExitOK || errout != "" {
		t.Fatalf("exit %d stderr %q", code, errout)
	}
	for _, want := range []string{"summary", "sarif", "html", "Nothing is written to disk", "makes no network call"} {
		if !strings.Contains(out, want) {
			t.Fatalf("help missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "nothing is sent anywhere") {
		t.Fatalf("help still claims nothing is sent:\n%s", out)
	}
}

func TestValidateCommand(t *testing.T) {
	code, out, errout := run("validate", "--rules", fx("rules", "architect.yaml"))
	if code != ExitOK || !strings.Contains(out, "valid:") || errout != "" {
		t.Fatalf("valid rules: exit %d out=%q err=%q", code, out, errout)
	}
	if code, _, _ := run("validate"); code != ExitUsage {
		t.Fatalf("missing --rules: exit %d, want %d", code, ExitUsage)
	}
	if code, _, _ := run("validate", "--rules", "does-not-exist.yaml"); code != ExitUsage {
		t.Fatalf("missing file: exit %d, want %d", code, ExitUsage)
	}
}
