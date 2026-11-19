package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/gutehall/Sightline/internal/rules"
	"github.com/gutehall/Sightline/internal/verdict"
)

const (
	formatJSON    = "json"
	formatSummary = "summary"
	formatSARIF   = "sarif"
	formatHTML    = "html"
)

const validateUsage = `Usage: sightline validate --rules <file>

Validates an architect rule file against the rule schema and checks for duplicate rule ids.

Flags:
  --rules <file>  the architect rule file to validate (required)

Exit codes:
  0  the rule file is valid
  2  the rule file is missing, unreadable, or invalid
`

func runValidate(args []string, stdout, stderr io.Writer) int {
	for _, a := range args {
		if a == "-h" || a == "--help" {
			fmt.Fprint(stdout, validateUsage)
			return ExitOK
		}
	}
	var rulesPath string
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&rulesPath, "rules", "", "")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(stderr, "sightline validate: %v\n\n%s", err, validateUsage)
		return ExitUsage
	}
	if len(fs.Args()) > 0 {
		fmt.Fprintf(stderr, "sightline validate: unexpected argument %q\n\n%s", fs.Args()[0], validateUsage)
		return ExitUsage
	}
	if rulesPath == "" {
		fmt.Fprintf(stderr, "sightline validate: a rule file is required (--rules <file>)\n\n%s", validateUsage)
		return ExitUsage
	}
	rs, err := rules.Load(rulesPath)
	if err != nil {
		return fail(stderr, err)
	}
	fmt.Fprintf(stdout, "valid: %d rule(s)\n", len(rs))
	return ExitOK
}

func validFormat(f string) bool {
	return f == "" || f == formatJSON || f == formatSummary || f == formatSARIF || f == formatHTML
}

func filterRulesOnly(v verdict.Verdict) verdict.Verdict {
	var out []verdict.Finding
	for _, f := range v.Findings {
		if f.Kind == verdict.KindRule {
			out = append(out, f)
		}
	}
	return verdict.Verdict{Version: v.Version, Findings: out}
}

func writeOutput(w io.Writer, format string, planPath string, v verdict.Verdict) error {
	switch format {
	case "", formatJSON:
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(v)
	case formatSummary:
		return writeSummary(w, v)
	case formatSARIF:
		return writeSARIF(w, planPath, v)
	case formatHTML:
		return writeHTML(w, planPath, v)
	default:
		return fmt.Errorf("unsupported format %q", format)
	}
}

func writeSummary(w io.Writer, v verdict.Verdict) error {
	var ruleFindings []verdict.Finding
	passed, failed, unknown, other := 0, 0, 0, 0
	for _, f := range v.Findings {
		if f.Kind != verdict.KindRule {
			other++
			continue
		}
		ruleFindings = append(ruleFindings, f)
		switch f.Result {
		case verdict.Allow:
			passed++
		case verdict.Unknown:
			unknown++
		default:
			failed++
		}
	}
	if _, err := fmt.Fprintf(w, "Rules: %d passed, %d failed, %d unknown", passed, failed, unknown); err != nil {
		return err
	}
	if other > 0 {
		if _, err := fmt.Fprintf(w, " (%d identity/path finding(s))", other); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}
	for _, f := range ruleFindings {
		status := "FAIL"
		if rules.Passed(f) {
			status = "PASS"
		}
		if _, err := fmt.Fprintf(w, "%s %s [%s] subject=%s action=%s resource=%s evidence=%s\n",
			status, f.RuleID, f.Result, f.Subject, f.Action, f.Resource, strings.Join(f.Evidence, "; ")); err != nil {
			return err
		}
	}
	return nil
}

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name    string      `json:"name"`
	Version string      `json:"version"`
	Rules   []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string       `json:"id"`
	ShortDescription sarifMessage `json:"shortDescription"`
}

type sarifResult struct {
	RuleID     string          `json:"ruleId"`
	Level      string          `json:"level"`
	Message    sarifMessage    `json:"message"`
	Locations  []sarifLocation `json:"locations,omitempty"`
	Properties map[string]any  `json:"properties,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

func writeSARIF(w io.Writer, planPath string, v verdict.Verdict) error {
	ruleSeen := map[string]string{}
	results := make([]sarifResult, 0)
	for _, f := range v.Findings {
		if f.Kind != verdict.KindRule {
			continue
		}
		if _, ok := ruleSeen[f.RuleID]; !ok {
			ruleSeen[f.RuleID] = f.Action
		}
		if rules.Passed(f) {
			continue
		}
		res := sarifResult{
			RuleID: f.RuleID,
			Level:  "error",
			Message: sarifMessage{
				Text: fmt.Sprintf("rule %s failed (%s): subject %s, action %s, resource %s. Evidence: %s",
					f.RuleID, f.Result, f.Subject, f.Action, f.Resource, strings.Join(f.Evidence, "; ")),
			},
			Properties: map[string]any{
				"result":   f.Result,
				"subject":  f.Subject,
				"action":   f.Action,
				"resource": f.Resource,
				"evidence": f.Evidence,
			},
		}
		if planPath != "" {
			res.Locations = []sarifLocation{{
				PhysicalLocation: sarifPhysicalLocation{
					ArtifactLocation: sarifArtifactLocation{URI: planPath},
				},
			}}
		}
		results = append(results, res)
	}
	ruleIDs := make([]string, 0, len(ruleSeen))
	for id := range ruleSeen {
		ruleIDs = append(ruleIDs, id)
	}
	sort.Strings(ruleIDs)
	sarifRules := make([]sarifRule, 0, len(ruleIDs))
	for _, id := range ruleIDs {
		sarifRules = append(sarifRules, sarifRule{
			ID:               id,
			ShortDescription: sarifMessage{Text: ruleSeen[id]},
		})
	}
	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{
				Driver: sarifDriver{
					Name:    "Sightline",
					Version: Version,
					Rules:   sarifRules,
				},
			},
			Results: results,
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(log)
}
