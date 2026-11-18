// Package identity answers whether a principal can call an S3 action on a bucket, from the graph.
package identity

import (
	"fmt"
	"sort"
	"strings"

	"github.com/gutehall/Sightline/internal/graph"
	"github.com/gutehall/Sightline/internal/policy"
	"github.com/gutehall/Sightline/internal/verdict"
)

// S3Actions are the actions evaluated for every principal and bucket.
var S3Actions = []string{"s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:ListBucket"}

const implicitDeny = "implicit-deny"

type bucket struct {
	name string
	arn  string
	pol  []policy.Statement // bucket policy statements
}

type role struct {
	node       graph.Resource
	subject    string
	statements []policy.Statement
	unresolved []string // managed policy ARNs that are not in the graph
}

// EvaluateS3 evaluates every role and every principal named in a bucket policy against every
// bucket, for each action in S3Actions. A resource the plan deletes is not part of the result.
//
// For a role, the identity policies and the bucket policy are both applied. An explicit Deny in
// either denies. A role needs an identity Allow; without one it is denied. For any other
// principal named in a bucket policy (another account, or "*"), only the bucket policy is
// applied, because that principal's identity policy is not in the graph.
//
// A statement that could apply but cannot be decided offline (a Condition, an unresolved value,
// or a resource pattern covering only part of the objects) makes the result unknown.
func EvaluateS3(g *graph.Graph) ([]verdict.Finding, error) {
	var buckets []bucket
	policiesFor := map[string][]policy.Statement{}
	var roles []role
	identity := map[string][]policy.Statement{} // role key -> statements
	managed := map[string][]policy.Statement{}  // policy ARN -> statements
	attach := map[string][]string{}             // role key -> managed policy ARNs

	live := func(r graph.Resource) bool { return r.Change != "delete" }

	for _, r := range g.Resources {
		if !live(r) {
			continue
		}
		switch r.Type {
		case graph.TypeS3BucketPolicy:
			st, err := policy.Parse(r.Policy, r.Address)
			if err != nil {
				return nil, err
			}
			policiesFor[r.Bucket] = append(policiesFor[r.Bucket], st...)
		case graph.TypeIAMPolicy:
			st, err := policy.Parse(r.Policy, r.Address)
			if err != nil {
				return nil, err
			}
			if r.Role != "" {
				identity[r.Role] = append(identity[r.Role], st...)
			}
			if r.ARN != "" {
				managed[r.ARN] = st
			}
		case graph.TypeIAMPolicyAttach:
			attach[r.Role] = append(attach[r.Role], r.PolicyARN)
		}
	}
	for _, r := range g.Resources {
		if !live(r) {
			continue
		}
		switch r.Type {
		case graph.TypeS3Bucket:
			arn := r.ARN
			if arn == "" {
				arn = "arn:aws:s3:::" + r.Name
			}
			buckets = append(buckets, bucket{name: r.Name, arn: arn, pol: policiesFor[r.Name]})
		case graph.TypeIAMRole:
			ro := role{node: r, subject: firstNonEmpty(r.ARN, r.Name, r.Address)}
			for _, key := range []string{r.Name, r.ARN} {
				if key == "" {
					continue
				}
				ro.statements = append(ro.statements, identity[key]...)
				for _, arn := range attach[key] {
					if m, ok := managed[arn]; ok {
						ro.statements = append(ro.statements, m...)
					} else {
						ro.unresolved = append(ro.unresolved, arn)
					}
				}
			}
			roles = append(roles, ro)
		}
	}

	var out []verdict.Finding
	for _, b := range buckets {
		known := map[string]bool{}
		for _, ro := range roles {
			if ro.node.ARN != "" {
				known[ro.node.ARN] = true
			}
			for _, a := range S3Actions {
				out = append(out, evalRole(ro, b, a))
			}
		}
		for _, p := range externalPrincipals(b, known) {
			for _, a := range S3Actions {
				out = append(out, evalExternal(p, b, a))
			}
		}
	}
	verdict.Sort(out)
	return out, nil
}

func objectAction(a string) bool { return a != "s3:ListBucket" }

// resourceFor is the ARN a request is made against: the bucket for ListBucket, otherwise all its objects.
func resourceFor(b bucket, action string) string {
	if objectAction(action) {
		return b.arn + "/*"
	}
	return b.arn
}

func finding(subject, action string, b bucket, result string, evidence ...string) verdict.Finding {
	return verdict.Finding{
		ID:       fmt.Sprintf("identity:%s:%s:%s", subject, action, b.name),
		Kind:     verdict.KindIdentity,
		Subject:  subject,
		Action:   action,
		Resource: b.arn,
		Result:   result,
		Evidence: evidence,
	}
}

func evalRole(ro role, b bucket, action string) verdict.Finding {
	res := resourceFor(b, action)
	var denyYes, denyMaybe, idAllow, idMaybe, bucketAllow []string

	for _, s := range ro.statements {
		m := s.Applies(s.Action(action), s.Resource(res))
		switch {
		case s.Effect == "Deny" && m == policy.Yes:
			denyYes = append(denyYes, s.Ref())
		case s.Effect == "Deny" && m == policy.Maybe:
			denyMaybe = append(denyMaybe, s.Ref())
		case s.Effect == "Allow" && m == policy.Yes:
			idAllow = append(idAllow, s.Ref())
		case s.Effect == "Allow" && m == policy.Maybe:
			idMaybe = append(idMaybe, s.Ref())
		}
	}
	for _, s := range b.pol {
		m := s.Applies(s.Action(action), s.Resource(res), s.Principal(ro.node.ARN))
		switch {
		case s.Effect == "Deny" && m == policy.Yes:
			denyYes = append(denyYes, s.Ref())
		case s.Effect == "Deny" && m == policy.Maybe:
			denyMaybe = append(denyMaybe, s.Ref())
		case s.Effect == "Allow" && m == policy.Yes:
			bucketAllow = append(bucketAllow, s.Ref())
		}
	}

	switch {
	case len(denyYes) > 0:
		return finding(ro.subject, action, b, verdict.Deny, uniq(denyYes)...)
	case len(denyMaybe) > 0:
		return finding(ro.subject, action, b, verdict.Unknown, uniq(denyMaybe)...)
	case len(idAllow) > 0:
		return finding(ro.subject, action, b, verdict.Allow, uniq(append(idAllow, bucketAllow...))...)
	case len(idMaybe) > 0:
		return finding(ro.subject, action, b, verdict.Unknown, uniq(idMaybe)...)
	case len(ro.unresolved) > 0:
		ev := make([]string, len(ro.unresolved))
		for i, a := range ro.unresolved {
			ev[i] = "attachment:" + a
		}
		return finding(ro.subject, action, b, verdict.Unknown, uniq(ev)...)
	}
	return finding(ro.subject, action, b, verdict.Deny, implicitDeny)
}

// externalPrincipals lists principals the bucket policy Allows that are not roles in the graph.
func externalPrincipals(b bucket, known map[string]bool) []string {
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		if !seen[p] && !known[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, s := range b.pol {
		if s.Effect != "Allow" {
			continue
		}
		if s.AnyPrincipal {
			add("*")
		}
		for _, p := range s.AWS {
			add(p)
		}
	}
	sort.Strings(out)
	return out
}

func evalExternal(principal string, b bucket, action string) verdict.Finding {
	res := resourceFor(b, action)
	var denyYes, denyMaybe, allow, allowMaybe []string
	for _, s := range b.pol {
		var pm policy.Match
		if principal == "*" {
			// Anyone: only a statement that names everyone applies to everyone.
			pm = policy.No
			if s.AnyPrincipal || containsStar(s.AWS) {
				pm = policy.Yes
			}
		} else {
			pm = s.Principal(principal)
		}
		m := s.Applies(s.Action(action), s.Resource(res), pm)
		switch {
		case s.Effect == "Deny" && m == policy.Yes:
			denyYes = append(denyYes, s.Ref())
		case s.Effect == "Deny" && m == policy.Maybe:
			denyMaybe = append(denyMaybe, s.Ref())
		case s.Effect == "Allow" && m == policy.Yes:
			allow = append(allow, s.Ref())
		case s.Effect == "Allow" && m == policy.Maybe:
			allowMaybe = append(allowMaybe, s.Ref())
		}
	}
	switch {
	case len(denyYes) > 0:
		return finding(principal, action, b, verdict.Deny, uniq(denyYes)...)
	case len(denyMaybe) > 0:
		return finding(principal, action, b, verdict.Unknown, uniq(denyMaybe)...)
	case len(allow) > 0:
		return finding(principal, action, b, verdict.Allow, uniq(allow)...)
	case len(allowMaybe) > 0:
		return finding(principal, action, b, verdict.Unknown, uniq(allowMaybe)...)
	}
	return finding(principal, action, b, verdict.Deny, implicitDeny)
}

func containsStar(l []string) bool {
	for _, s := range l {
		if s == "*" {
			return true
		}
	}
	return false
}

func uniq(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func firstNonEmpty(vs ...string) string {
	for _, v := range vs {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
