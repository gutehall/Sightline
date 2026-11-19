// Package cli is the sightline command line entry point.
package cli

import (
	"fmt"
	"io"
)

// Version is set at build time with -ldflags "-X github.com/gutehall/Sightline/internal/cli.Version=...".
var Version = "dev"

// Exit codes. 0 is a pass, 1 is a failed review, 2 is a usage or input error.
const (
	ExitOK    = 0
	ExitFail  = 1
	ExitUsage = 2
)

type command struct {
	name    string
	summary string
	run     func(args []string, stdout, stderr io.Writer) int
}

// commands lists every command, built or not. Order is the help order.
var commands = []command{
	{name: "review", summary: "review a plan against the architect rules", run: runReview},
	{name: "validate", summary: "validate an architect rule file", run: runValidate},
	{name: "version", summary: "print the Sightline version", run: runVersion},
}

// Run executes sightline with args (without the program name) and returns the exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return ExitUsage
	}
	switch args[0] {
	case "-h", "--help", "help":
		usage(stdout)
		return ExitOK
	case "-v", "--version":
		fmt.Fprintln(stdout, Version)
		return ExitOK
	}
	for _, c := range commands {
		if c.name != args[0] {
			continue
		}
		if c.run == nil {
			fmt.Fprintf(stderr, "sightline %s: not implemented\n", c.name)
			return ExitUsage
		}
		return c.run(args[1:], stdout, stderr)
	}
	fmt.Fprintf(stderr, "sightline: unknown command %q\n", args[0])
	usage(stderr)
	return ExitUsage
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "Usage: sightline <command> [arguments]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Commands:")
	for _, c := range commands {
		fmt.Fprintf(w, "  %-8s %s\n", c.name, c.summary)
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Flags:")
	fmt.Fprintln(w, "  --version  print the Sightline version")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Exit codes: 0 pass, 1 review failed, 2 usage or input error.")
}

func runVersion(_ []string, stdout, _ io.Writer) int {
	fmt.Fprintln(stdout, Version)
	return ExitOK
}
