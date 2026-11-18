// Package policy parses IAM-style policy documents and matches statements offline.
//
// Matching is three-valued. Yes and No are proved. Maybe means the statement could apply but
// something it depends on cannot be decided from the plan: a Condition, a NotPrincipal, a
// placeholder for an unresolved value, or a resource pattern that covers only part of what is
// asked about. Callers must treat Maybe as unknown, never as allow.
package policy

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Match is a three-valued answer.
type Match int

const (
	No Match = iota
	Maybe
	Yes
)

// All combines matches: No if any is No, else Maybe if any is Maybe, else Yes.
func All(ms ...Match) Match {
	out := Yes
	for _, m := range ms {
		switch m {
		case No:
			return No
		case Maybe:
			out = Maybe
		}
	}
	return out
}

// Statement is one policy statement.
type Statement struct {
	Sid    string
	Effect string // "Allow" or "Deny"
	Source string // address of the policy it came from

	AnyPrincipal bool     // "Principal": "*"
	AWS          []string // "Principal": {"AWS": ...}
	OtherPrinc   bool     // Service, Federated, or CanonicalUser principals
	NotPrincipal bool

	Actions      []string
	NotActions   []string
	Resources    []string
	NotResources []string

	HasCondition bool
}

// Ref names the statement in evidence: its Sid, or the policy address when it has none.
func (s Statement) Ref() string {
	if s.Sid != "" {
		return s.Sid
	}
	return s.Source
}

// Parse reads a policy document. source is the policy's address in the graph.
func Parse(raw json.RawMessage, source string) ([]Statement, error) {
	var doc struct {
		Statement json.RawMessage `json:"Statement"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	var items []map[string]json.RawMessage
	if len(doc.Statement) > 0 && doc.Statement[0] == '[' {
		if err := json.Unmarshal(doc.Statement, &items); err != nil {
			return nil, fmt.Errorf("%s: Statement: %w", source, err)
		}
	} else if len(doc.Statement) > 0 {
		var one map[string]json.RawMessage
		if err := json.Unmarshal(doc.Statement, &one); err != nil {
			return nil, fmt.Errorf("%s: Statement: %w", source, err)
		}
		items = []map[string]json.RawMessage{one}
	}

	var out []Statement
	for i, it := range items {
		st := Statement{Source: source}
		var err error
		str := func(k string) (string, error) {
			v, ok := it[k]
			if !ok {
				return "", nil
			}
			var s string
			if err := json.Unmarshal(v, &s); err != nil {
				return "", fmt.Errorf("%s: statement %d: %s: %w", source, i, k, err)
			}
			return s, nil
		}
		if st.Sid, err = str("Sid"); err != nil {
			return nil, err
		}
		if st.Effect, err = str("Effect"); err != nil {
			return nil, err
		}
		if st.Effect != "Allow" && st.Effect != "Deny" {
			return nil, fmt.Errorf("%s: statement %d: Effect must be Allow or Deny", source, i)
		}
		for k, dst := range map[string]*[]string{"Action": &st.Actions, "NotAction": &st.NotActions, "Resource": &st.Resources, "NotResource": &st.NotResources} {
			if *dst, err = strList(it[k]); err != nil {
				return nil, fmt.Errorf("%s: statement %d: %s: %w", source, i, k, err)
			}
		}
		if len(st.Actions) == 0 && len(st.NotActions) == 0 {
			return nil, fmt.Errorf("%s: statement %d: no Action or NotAction", source, i)
		}
		_, st.HasCondition = it["Condition"]
		_, st.NotPrincipal = it["NotPrincipal"]
		if p, ok := it["Principal"]; ok {
			if err := parsePrincipal(p, &st); err != nil {
				return nil, fmt.Errorf("%s: statement %d: Principal: %w", source, i, err)
			}
		}
		out = append(out, st)
	}
	return out, nil
}

func strList(raw json.RawMessage) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if raw[0] == '[' {
		var l []string
		return l, json.Unmarshal(raw, &l)
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, err
	}
	return []string{s}, nil
}

func parsePrincipal(raw json.RawMessage, st *Statement) error {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		if s == "*" {
			st.AnyPrincipal = true
			return nil
		}
		return fmt.Errorf("unexpected %q", s)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return err
	}
	for k, v := range m {
		l, err := strList(v)
		if err != nil {
			return err
		}
		if k == "AWS" {
			st.AWS = append(st.AWS, l...)
		} else {
			st.OtherPrinc = true
		}
	}
	return nil
}

// Glob matches s against pattern, where * matches any run and ? any one character.
func Glob(pattern, s string) bool {
	p, t := []rune(pattern), []rune(s)
	pi, ti, star, mark := 0, 0, -1, 0
	for ti < len(t) {
		switch {
		case pi < len(p) && (p[pi] == '?' || p[pi] == t[ti]) && p[pi] != '*':
			pi++
			ti++
		case pi < len(p) && p[pi] == '*':
			star, mark = pi, ti
			pi++
		case star >= 0:
			pi = star + 1
			mark++
			ti = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

func hasPlaceholder(s string) bool { return strings.Contains(s, "${") }

// Action reports whether the statement's Action or NotAction covers action (case-insensitive).
func (s Statement) Action(action string) Match {
	a := strings.ToLower(action)
	any := func(ps []string) Match {
		for _, p := range ps {
			if hasPlaceholder(p) {
				return Maybe
			}
			if Glob(strings.ToLower(p), a) {
				return Yes
			}
		}
		return No
	}
	if len(s.Actions) > 0 {
		return any(s.Actions)
	}
	switch any(s.NotActions) {
	case Yes:
		return No
	case Maybe:
		return Maybe
	}
	return Yes
}

// Resource reports whether the statement's Resource or NotResource covers q.
// q is an ARN. If q ends in "*" it stands for a family of objects and a statement that covers
// only part of the family is Maybe. A statement with no Resource list matches any resource.
func (s Statement) Resource(q string) Match {
	if len(s.Resources) == 0 && len(s.NotResources) == 0 {
		return Yes
	}
	rel := func(ps []string) Match {
		best := No
		for _, p := range ps {
			switch r := relation(p, q); {
			case r == Yes:
				return Yes
			case r == Maybe:
				best = Maybe
			}
		}
		return best
	}
	if len(s.Resources) > 0 {
		return rel(s.Resources)
	}
	switch rel(s.NotResources) {
	case Yes:
		return No
	case Maybe:
		return Maybe
	}
	return Yes
}

func relation(pattern, q string) Match {
	if hasPlaceholder(pattern) || hasPlaceholder(q) {
		return Maybe
	}
	if !strings.ContainsAny(q, "*?") {
		if Glob(pattern, q) {
			return Yes
		}
		return No
	}
	qp := literalPrefix(q)
	// The pattern covers every string q stands for when it matches q's own text and has no '?':
	// each '*' in q is then absorbed by a '*' in the pattern, so any expansion of it matches too.
	if pattern == "*" || (!strings.Contains(pattern, "?") && Glob(pattern, q)) {
		return Yes
	}
	if !strings.ContainsAny(pattern, "*?") {
		// A literal can only be one member of the family, and only if it lies under q's prefix.
		if strings.HasPrefix(pattern, qp) {
			return Maybe
		}
		return No
	}
	pp := literalPrefix(pattern)
	if strings.HasPrefix(pp, qp) || strings.HasPrefix(qp, pp) {
		return Maybe
	}
	return No
}

func literalPrefix(s string) string {
	if i := strings.IndexAny(s, "*?"); i >= 0 {
		return s[:i]
	}
	return s
}

// AccountOf returns the account id of an IAM ARN, or "".
func AccountOf(arn string) string {
	if p := strings.Split(arn, ":"); len(p) >= 5 && p[0] == "arn" && p[2] == "iam" {
		return p[4]
	}
	return ""
}

// Principal reports whether the statement's Principal covers the principal with this ARN.
// An account root ("arn:aws:iam::123456789012:root", or the bare id) covers principals of that account.
func (s Statement) Principal(arn string) Match {
	if s.NotPrincipal {
		return Maybe
	}
	if s.AnyPrincipal {
		return Yes
	}
	if hasPlaceholder(arn) {
		return Maybe
	}
	acct := AccountOf(arn)
	best := No
	for _, p := range s.AWS {
		switch {
		case hasPlaceholder(p):
			best = Maybe
		case p == "*" || p == arn || Glob(p, arn):
			return Yes
		case acct != "" && (p == acct || p == "arn:aws:iam::"+acct+":root"):
			return Yes
		}
	}
	return best
}

// IsConditional reports whether the statement carries a Condition the offline review cannot evaluate.
func (s Statement) IsConditional() bool { return s.HasCondition }

// Applies combines matches with the statement's Condition: a Condition downgrades Yes to Maybe.
func (s Statement) Applies(ms ...Match) Match {
	m := All(ms...)
	if m == Yes && s.HasCondition {
		return Maybe
	}
	return m
}

// PrincipalDirect reports whether the statement names the principal itself, or anyone, as opposed
// to an account root. A key policy that names a role directly is enough on its own; one that names
// only the account root hands the decision to the account's IAM policies.
func (s Statement) PrincipalDirect(arn string) Match {
	if s.NotPrincipal {
		return Maybe
	}
	if s.AnyPrincipal {
		return Yes
	}
	if hasPlaceholder(arn) {
		return Maybe
	}
	best := No
	for _, p := range s.AWS {
		switch {
		case hasPlaceholder(p):
			best = Maybe
		case p == "*" || p == arn || (strings.Contains(p, "*") && Glob(p, arn)):
			return Yes
		}
	}
	return best
}
