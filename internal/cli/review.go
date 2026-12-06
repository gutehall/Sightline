package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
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
  a CloudFormation template file      (a new stack: every resource is a create; JSON or YAML)
  a CDK synth directory               (cdk synth; holds manifest.json)

Flags:
  --template <file>    the template a change set applies (required with a change set; JSON or YAML)
  --scp <file>         a local service control policy JSON file to apply. Repeat it to stack
                       layers (root, OU, account): a Deny in any layer denies, and a layer with
                       an Allow must also allow
  --session-policy <file>  a local session policy JSON file to apply to every role, or
                       <role>=<file> to apply it to one role, by name or ARN. Repeat it once per role
  --rcp <file>         a local resource control policy JSON file to apply. Repeat it to stack layers
  --rules <file>       the architect rule file (required; an empty list is {"version":1,"rules":[]})
  --format <fmt>       output format: json (default), summary, sarif, or html
  --only-rules         include only rule findings in the output (omit raw identity and path findings)
  --account-id <id>    fill AWS::AccountId for CloudFormation and CDK inputs
  --region <region>    fill AWS::Region for CloudFormation and CDK inputs
  --live               read the account to resolve hops the plan leaves unknown. Only the
                       sightline-live build has it. It sends resource ids and managed policy ARNs
                       from the plan to the AWS API (read-only get and describe calls). The plan
                       file is not uploaded. Off by default; this build makes no network call.

The verdict is printed to stdout. Nothing is written to disk. --format chooses json (the default), summary, sarif, or html.

The default build makes no network call. With --live, only the sightline-live build sends the ids and ARNs named above.

Exit codes:
  0  the plan and the rule file are valid and no rule fails
  1  one or more rules fail (unknown counts as a failure: a rule that needs a proof is not given the benefit of the doubt)
  2  the plan, the SCP file, or the rule file is missing, cannot be read, or fails validation
`

type reviewArgs struct {
	input, template, rules, account, region, format string
	scp, sessionPolicy, rcp                         multiFlag // each may repeat
	live, onlyRules                                 bool
}

// multiFlag is a flag that can be given more than once. The values keep their command-line order.
type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

// LiveAPI makes the API the live read talks to. It is nil in the default sightline build, which
// has no AWS support and cannot make a call. The sightline-live build sets it.
var LiveAPI func(ctx context.Context, region string) (live.API, error)

func parseReviewArgs(args []string, stderr io.Writer) (reviewArgs, bool) {
	var a reviewArgs
	fs := flag.NewFlagSet("review", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&a.template, "template", "", "")
	fs.Var(&a.scp, "scp", "")
	fs.Var(&a.sessionPolicy, "session-policy", "")
	fs.Var(&a.rcp, "rcp", "")
	fs.StringVar(&a.rules, "rules", "", "")
	fs.StringVar(&a.format, "format", formatJSON, "")
	fs.BoolVar(&a.onlyRules, "only-rules", false, "")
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
	if !validFormat(a.format) {
		fmt.Fprintf(stderr, "sightline review: unsupported --format %q (want json, summary, sarif, or html)\n\n%s", a.format, reviewUsage)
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
	var opts identity.Options
	for _, f := range []struct {
		paths []string
		load  func(string) (graph.RawPolicy, *loader.Report, error)
		dst   *[]graph.RawPolicy
	}{
		{a.scp, loader.LoadSCP, &opts.SCPs},
		{a.rcp, loader.LoadResourceControlPolicy, &opts.RCPs},
	} {
		for _, path := range f.paths {
			raw, frep, err := f.load(path)
			if err != nil {
				return fail(stderr, err)
			}
			*f.dst = append(*f.dst, raw)
			rep.Dropped = append(rep.Dropped, frep.Dropped...)
		}
	}
	if err := loadSessionPolicies(a.sessionPolicy, g, &opts, rep); err != nil {
		return fail(stderr, err)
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
	findings := append(idf, path.EvaluateAll(g)...)
	findings = append(findings, rules.Apply(rs, g, findings)...)
	v := verdict.New(findings)

	// Skipped types as names and counts, and how many secret-shaped values were dropped. Never the values.
	rep.WriteSummary(stderr, g)

	outVerdict := v
	if a.onlyRules {
		outVerdict = filterRulesOnly(v)
	}
	if err := writeOutput(stdout, a.format, a.input, outVerdict); err != nil {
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
// loadSessionPolicies reads the --session-policy values. A bare file applies to every role. A
// <role>=<file> binding applies to that role (decision 0008). A bare file beside a binding, two files
// for one role, and a role that is not in the graph are invalid input: a silent skip would hide a typo.
func loadSessionPolicies(values []string, g *graph.Graph, opts *identity.Options, rep *loader.Report) error {
	roles := map[string]string{} // a role's name or ARN -> one key for the role
	for _, r := range g.Resources {
		if r.Type == graph.TypeIAMRole && r.Change != "delete" {
			key := r.Address
			for _, k := range []string{r.Name, r.ARN} {
				if k != "" {
					roles[k] = key
				}
			}
		}
	}
	bare := 0
	bound := map[string]bool{}
	for _, v := range values {
		role, path := "", v
		if i := strings.Index(v, "="); i > 0 {
			if _, err := os.Stat(v); err != nil { // a file whose own name has an "=" is a bare file
				role, path = v[:i], v[i+1:]
			}
		}
		raw, frep, err := loader.LoadSessionPolicy(path)
		if err != nil {
			return err
		}
		rep.Dropped = append(rep.Dropped, frep.Dropped...)
		if role == "" {
			bare++
			opts.SessionPolicy = raw
			continue
		}
		key, known := roles[role]
		if !known {
			return fmt.Errorf("%w: --session-policy names a role that is not in the plan", loader.ErrInvalidPlan)
		}
		if bound[key] {
			return fmt.Errorf("%w: --session-policy is given twice for one role", loader.ErrInvalidPlan)
		}
		bound[key] = true
		opts.SessionBindings = append(opts.SessionBindings, identity.SessionBinding{Role: role, Policy: raw})
	}
	if bare > 1 || (bare == 1 && len(bound) > 0) {
		return fmt.Errorf("%w: --session-policy <file> applies to every role, so it cannot be given twice or beside a <role>=<file> binding", loader.ErrInvalidPlan)
	}
	return nil
}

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
		// Terraform plans and change sets are JSON. A file that is not JSON can still be a
		// CloudFormation template written in YAML.
		g, rep, yerr := loader.ParseCloudFormationTemplate(data, opts, "cloudformation")
		if yerr != nil {
			return nil, nil, fmt.Errorf("%s: %w", a.input, yerr)
		}
		return g, rep, nil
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
