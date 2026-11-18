// Package verdict is the review output. It mirrors schemas/verdict.schema.json.
package verdict

import "sort"

// Version is the verdict schema version.
const Version = 1

// Finding kinds.
const (
	KindIdentity = "identity"
	KindPath     = "path"
	KindRule     = "rule"
)

// Results. Unknown is a proved gap: it is not an allow and it is not reachable.
const (
	Allow       = "allow"
	Deny        = "deny"
	Reachable   = "reachable"
	Unreachable = "unreachable"
	Unknown     = "unknown"
)

// Finding is one verdict line.
type Finding struct {
	ID       string   `json:"id"`
	Kind     string   `json:"kind"`
	Subject  string   `json:"subject"`
	Action   string   `json:"action"`
	Resource string   `json:"resource"`
	Result   string   `json:"result"`
	Evidence []string `json:"evidence"`
	RuleID   string   `json:"rule_id,omitempty"`
}

// Verdict is the document the review prints.
type Verdict struct {
	Version  int       `json:"version"`
	Findings []Finding `json:"findings"`
}

// New returns a verdict with findings in the stable order: kind, subject, resource, action.
func New(findings []Finding) Verdict {
	out := append([]Finding{}, findings...)
	Sort(out)
	return Verdict{Version: Version, Findings: out}
}

// Sort orders findings by kind, then subject, then resource, then action, so a rerun diffs clean.
func Sort(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		switch {
		case a.Kind != b.Kind:
			return a.Kind < b.Kind
		case a.Subject != b.Subject:
			return a.Subject < b.Subject
		case a.Resource != b.Resource:
			return a.Resource < b.Resource
		}
		return a.Action < b.Action
	})
}

// Proves reports whether the finding is a proof of want. A rule that requires a proof must call
// this and nothing weaker: unknown is a proved gap, so it never proves anything, not even the
// result a reviewer would hope for.
func (f Finding) Proves(want string) bool {
	return f.Result != Unknown && f.Result == want
}
