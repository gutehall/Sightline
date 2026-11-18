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
