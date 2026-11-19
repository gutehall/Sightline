package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/gutehall/Sightline/internal/graph"
	"github.com/gutehall/Sightline/internal/identity"
	"github.com/gutehall/Sightline/internal/live"
	"github.com/gutehall/Sightline/internal/loader"
	"github.com/gutehall/Sightline/internal/path"
	"github.com/gutehall/Sightline/internal/rules"
	"github.com/gutehall/Sightline/internal/verdict"
)

const reviewUsage = `Usage: sightline review [flags] <plan>

<plan> is one of:
  a Terraform plan JSON file          (terraform show -json plan.out)
  a CloudFormation change set file    (aws cloudformation describe-change-set), with --template
  a CloudFormation template file      (a new stack: every resource is a create)
  a CDK synth directory               (cdk synth; holds manifest.json)

Flags:
  --template <file>    the template a change set applies (required with a change set)
  --scp <file>         a local service control policy JSON file to apply
  --session-policy <file>  a local session policy JSON file to apply
  --rcp <file>         a local resource control policy JSON file to apply
  --rules <file>       the architect rule file (required; an empty list is {"version":1,"rules":[]})
  --account-id <id>    fill AWS::AccountId for CloudFormation and CDK inputs
  --region <region>    fill AWS::Region for CloudFormation and CDK inputs
  --live               read the account to resolve hops the plan leaves unknown. Only the
                       sightline-live build has it. It sends resource ids and managed policy ARNs
                       from the plan to the AWS API (read-only get and describe calls). The plan
                       file is not uploaded. Off by default; this build makes no network call.

The verdict is printed to stdout as JSON. Nothing is written to disk and nothing is sent anywhere.

Exit codes:
  0  the plan and the rule file are valid and no rule fails
  1  one or more rules fail (unknown counts as a failure: a rule that needs a proof is not given the benefit of the doubt)
  2  the plan, the SCP file, or the rule file is missing, cannot be read, or fails validation
`

type reviewArgs struct {
	input, template, scp, sessionPolicy, rcp, rules, account, region string
	live                                                             bool
}

// LiveAPI makes the API the live read talks to. It is nil in the default sightline build, which
// has no AWS support and cannot make a call. The sightline-live build sets it.
var LiveAPI func(ctx context.Context, region string) (live.API, error)

func parseReviewArgs(args []string, stderr io.Writer) (reviewArgs, bool) {
	var a reviewArgs
	fs := flag.NewFlagSet("review", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&a.template, "template", "", "")
	fs.StringVar(&a.scp, "scp", "", "")
	fs.StringVar(&a.sessionPolicy, "session-policy", "", "")
	fs.StringVar(&a.rcp, "rcp", "", "")
	fs.StringVar(&a.rules, "rules", "", "")
	fs.StringVar(&a.account, "account-id", "", "")
	fs.StringVar(&a.region, "region", "", "")
	fs.BoolVar(&a.live, "live", false, "")
	var positional []string
	for len(args) > 0 {
		if err := fs.Parse(args); err != nil {
			fmt.Fprintf(stderr, "sightline review: %v\n\n%s", err, reviewUsage)
			return a, false
		}
		rest := fs.Args()
		if len(rest) == 0 {
			break
		}
		positional = append(positional, rest[0])
		args = rest[1:]
	}
	if len(positional) != 1 {
		fmt.Fprintf(stderr, "sightline review: expected one plan argument, got %d\n\n%s", len(positional), reviewUsage)
		return a, false
	}
	a.input = positional[0]
	return a, true
}

func runReview(args []string, stdout, stderr io.Writer) int {
	for _, a := range args {
		if a == "-h" || a == "--help" {
			fmt.Fprint(stdout, reviewUsage)
			return ExitOK
		}
	}
	a, ok := parseReviewArgs(args, stderr)
	if !ok {
		return ExitUsage
	}

	// A review with no rule file cannot fail, so it must not quietly pass: the file is required.
	if a.rules == "" {
		fmt.Fprint(stderr, "sightline review: a rule file is required (--rules <file>); an empty list is {\"version\":1,\"rules\":[]}\n")
		return ExitUsage
	}
	// The rule file is validated before the plan is loaded and before any finding is judged.
	rs, err := rules.Load(a.rules)
	if err != nil {
		return fail(stderr, err)
	}

	g, rep, err := loadInput(a)
	if err != nil {
		return fail(stderr, err)
	}
	if a.scp != "" {
		scp, srep, err := loader.LoadSCP(a.scp)
		if err != nil {
			return fail(stderr, err)
		}
		g.SCP = scp
		rep.Dropped = append(rep.Dropped, srep.Dropped...)
	}

	var opts identity.Options
	for _, f := range []struct {
		path string
		load func(string) (graph.RawPolicy, *loader.Report, error)
		dst  *graph.RawPolicy
	}{
		{a.sessionPolicy, loader.LoadSessionPolicy, &opts.SessionPolicy},
		{a.rcp, loader.LoadResourceControlPolicy, &opts.ResourceControlPolicy},
	} {
		if f.path == "" {
			continue
		}
		raw, frep, err := f.load(f.path)
		if err != nil {
			return fail(stderr, err)
		}
		*f.dst = raw
		rep.Dropped = append(rep.Dropped, frep.Dropped...)
	}

	if a.live {
		if LiveAPI == nil {
			fmt.Fprint(stderr, "sightline review: --live needs the sightline-live build. This build has no AWS support and makes no network call.\n")
			return ExitUsage
		}
		runLive(g, a.region, stderr)
	}

	idf, err := identity.Evaluate(g, opts)
	if err != nil {
		return fail(stderr, err)
	}
	findings := append(idf, path.EvaluateS3Reach(g)...)
	findings = append(findings, path.EvaluateServiceReach(g)...)
	findings = append(findings, rules.Apply(rs, g, findings)...)
	v := verdict.New(findings)

	// Skipped types as names and counts, and how many secret-shaped values were dropped. Never the values.
	rep.WriteSummary(stderr, g)

	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return fail(stderr, err)
	}

	// The verdict above names each failing rule (rule_id) and finding (id). Repeat them on stderr
	// so a CI log shows why the check failed without opening the JSON.
	failed := rules.Failed(v.Findings)
	for _, f := range failed {
		fmt.Fprintf(stderr, "FAIL %s: %s (%s)\n", f.RuleID, f.ID, f.Result)
	}
	if len(failed) > 0 {
		return ExitFail
	}
	return ExitOK
}

// fail prints an input error and returns the usage/input exit code. Error text never carries a
// secret-shaped value: the loaders do not put one in an error.
func fail(stderr io.Writer, err error) int {
	var pe *os.PathError
	switch {
	case errors.Is(err, loader.ErrInvalidPlan), errors.Is(err, rules.ErrInvalid):
		fmt.Fprintf(stderr, "sightline review: %v\n", err)
	case errors.As(err, &pe):
		fmt.Fprintf(stderr, "sightline review: cannot read %s: %v\n", pe.Path, pe.Err)
	default:
		fmt.Fprintf(stderr, "sightline review: %v\n", err)
	}
	return ExitUsage
}

// loadInput works out what the input is and loads it into the graph.
func loadInput(a reviewArgs) (*graph.Graph, *loader.Report, error) {
	opts := loader.CFNOptions{AccountID: a.account, Region: a.region}

	info, err := os.Stat(a.input)
	if err != nil {
		return nil, nil, err
	}
	if info.IsDir() {
		return loader.LoadCDKSynth(a.input, opts)
	}

	data, err := os.ReadFile(a.input)
	if err != nil {
		return nil, nil, err
	}
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(data, &probe); err != nil {
		return nil, nil, fmt.Errorf("%w: %s is not JSON: %v", loader.ErrInvalidPlan, a.input, err)
	}
	switch {
	case has(probe, "resource_changes"):
		return loader.ParseTerraformPlan(data)
	case has(probe, "Changes"):
		if a.template == "" {
			return nil, nil, fmt.Errorf("%w: a change set needs --template, the template it applies", loader.ErrInvalidPlan)
		}
		tpl, err := os.ReadFile(a.template)
		if err != nil {
			return nil, nil, err
		}
		return loader.ParseCloudFormationChangeSet(data, tpl, opts)
	case has(probe, "Resources"):
		return loader.ParseCloudFormationTemplate(data, opts, "cloudformation")
	}
	return nil, nil, fmt.Errorf("%w: %s is not a Terraform plan, a CloudFormation change set or template, or a CDK synth directory", loader.ErrInvalidPlan, a.input)
}

func has(m map[string]json.RawMessage, k string) bool {
	_, ok := m[k]
	return ok
}

// runLive reads the account for the hops the plan leaves unknown and adds what it finds to the graph.
// A failure to start, a missing credential, or a denied call leaves the hop unknown and is named on
// stderr; it never stops the review.
func runLive(g *graph.Graph, region string, stderr io.Writer) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	api, err := LiveAPI(ctx, region)
	if err != nil {
		fmt.Fprintf(stderr, "live: could not start the live read: %s\n", live.Reason(err))
		return
	}
	for _, line := range live.Enrich(ctx, g, api).Summary() {
		fmt.Fprintln(stderr, line)
	}
}
