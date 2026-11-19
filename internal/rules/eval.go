package rules

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/gutehall/Sightline/internal/graph"
	"github.com/gutehall/Sightline/internal/identity"
	"github.com/gutehall/Sightline/internal/path"
	"github.com/gutehall/Sightline/internal/policy"
	"github.com/gutehall/Sightline/internal/verdict"
)

// Rule findings use the verdict result words this way:
//
//	allow   the rule holds, and the review proved it
//	deny    a finding contradicts the rule
//	unknown the rule required a proof the review could not give; this fails the rule too
//
// A rule passes only on allow.

// Passed reports whether a rule finding passes. Only an allow passes; unknown fails.
func Passed(f verdict.Finding) bool { return f.Result == verdict.Allow }

// Failed lists the rule findings that fail.
func Failed(findings []verdict.Finding) []verdict.Finding {
	var out []verdict.Finding
	for _, f := range findings {
		if f.Kind == verdict.KindRule && !Passed(f) {
			out = append(out, f)
		}
	}
	return out
}

// Apply judges the graph and the identity and path findings against the rules and returns one
// rule finding per rule and subject (see each kind below). The input findings are not changed.
func Apply(rs []Rule, g *graph.Graph, findings []verdict.Finding) []verdict.Finding {
	ev := &evaluator{g: g, findings: findings}
	ev.index()
	var out []verdict.Finding
	for _, r := range rs {
		switch r.Kind {
		case KindAllowedRegions:
			out = append(out, ev.regions(r)...)
		case KindNoPublicPath:
			out = append(out, ev.noPublicPath(r)...)
		case KindBanCrossAccount:
			out = append(out, ev.banCrossAccount(r)...)
		case KindAllowPrincipalOn:
			out = append(out, ev.principalAction(r)...)
		case KindRequirePath:
			out = append(out, ev.requirePath(r)...)
		}
	}
	verdict.Sort(out)
	return out
}

type bucketInfo struct {
	name string
	arn  string
}

type evaluator struct {
	g        *graph.Graph
	findings []verdict.Finding
	buckets  []bucketInfo
	targets  []identity.Target
}

func (e *evaluator) index() {
	e.targets, _ = identity.Targets(e.g)
	for _, r := range e.g.Resources {
		if r.Change == "delete" || r.Type != graph.TypeS3Bucket {
			continue
		}
		arn := r.ARN
		if arn == "" {
			arn = "arn:aws:s3:::" + r.Name
		}
		e.buckets = append(e.buckets, bucketInfo{name: r.Name, arn: arn})
	}
	sort.Slice(e.buckets, func(i, j int) bool { return e.buckets[i].name < e.buckets[j].name })
}

// matchPattern: exact, or one trailing wildcard.
func matchPattern(pattern, s string) bool {
	if strings.HasSuffix(pattern, "*") {
		return strings.HasPrefix(s, strings.TrimSuffix(pattern, "*"))
	}
	return pattern == s
}

func (e *evaluator) matching(pattern string) []bucketInfo {
	var out []bucketInfo
	for _, b := range e.buckets {
		if matchPattern(pattern, b.name) {
			out = append(out, b)
		}
	}
	return out
}

func ruleFinding(r Rule, subject, action, resource, result string, evidence ...string) verdict.Finding {
	if len(evidence) == 0 {
		evidence = []string{"none"}
	}
	return verdict.Finding{
		ID:       fmt.Sprintf("rule:%s:%s", r.ID, resource),
		Kind:     verdict.KindRule,
		Subject:  subject,
		Action:   action,
		Resource: resource,
		Result:   result,
		Evidence: evidence,
		RuleID:   r.ID,
	}
}

// ---- allowed_regions: one finding for the plan ----

var azSuffix = regexp.MustCompile(`^([a-z]{2}(?:-[a-z]+)+-[0-9]+)[a-z]$`)
var serviceRegion = regexp.MustCompile(`^com\.amazonaws\.([a-z]{2}(?:-[a-z]+)+-[0-9]+)\.`)

// regionOf returns where a resource says it lives. ok is false for a regional type whose region
// the plan does not give; known is false for a type that has no region to check.
func regionOf(r graph.Resource) (region string, regional, ok bool) {
	switch r.Type {
	case graph.TypeS3Bucket, graph.TypeKMSKey, graph.TypeSecret, graph.TypeDynamoDBTable:
		return r.Region, true, r.Region != "" && !strings.Contains(r.Region, "${")
	case graph.TypeSubnet:
		if m := azSuffix.FindStringSubmatch(r.AvailabilityZone); m != nil {
			return m[1], true, true
		}
		return "", true, false
	case graph.TypeVPCGatewayEndpoint, graph.TypeVPCInterfaceEndpoint:
		if m := serviceRegion.FindStringSubmatch(r.Service); m != nil {
			return m[1], true, true
		}
		return "", true, false
	}
	return "", false, false
}

// regions: a resource with a known region outside the allowed list denies. A regional resource
// (bucket, subnet, gateway endpoint) whose region the plan does not give cannot be proved to be
// inside, so it makes the result unknown. With none of either, the rule holds.
func (e *evaluator) regions(r Rule) []verdict.Finding {
	allowed := map[string]bool{}
	for _, a := range r.Regions {
		allowed[a] = true
	}
	resource := "regions:" + strings.Join(sortedCopy(r.Regions), ",")
	var outside, undetermined []string
	for _, res := range e.g.Resources {
		if res.Change == "delete" {
			continue
		}
		region, regional, ok := regionOf(res)
		switch {
		case !regional:
		case !ok:
			undetermined = append(undetermined, "region-unknown:"+res.Address)
		case !allowed[region]:
			outside = append(outside, "outside:"+res.Address+":"+region)
		}
	}
	switch {
	case len(outside) > 0:
		return []verdict.Finding{ruleFinding(r, "plan", KindAllowedRegions, resource, verdict.Deny, outside...)}
	case len(undetermined) > 0:
		return []verdict.Finding{ruleFinding(r, "plan", KindAllowedRegions, resource, verdict.Unknown, undetermined...)}
	}
	return []verdict.Finding{ruleFinding(r, "plan", KindAllowedRegions, resource, verdict.Allow, "all regions in the plan are allowed")}
}

// ---- no_public_path: one finding per matching resource ----

// noPublicPath: a resource has a public path when a subnet has a route to an internet gateway and
// some principal is allowed to use the resource. Such a resource denies. If no subnet has such a
// route, or every principal is proved denied, there is no public path. A principal the review could
// not decide makes the result unknown.
//
// The rule names a bucket with `bucket`, and a key, secret, or table with `resource`. A key matches
// by its alias or its id.
func (e *evaluator) noPublicPath(r Rule) []verdict.Finding {
	internet := path.InternetFacing(e.g)
	type subject struct{ ref, what string }
	var subjects []subject
	if r.Bucket != "" {
		for _, b := range e.matching(r.Bucket) {
			subjects = append(subjects, subject{b.arn, "bucket"})
		}
	}
	if r.Resource != "" {
		for _, t := range e.targets {
			if t.Kind != identity.KindBucket && matchesAny(r.Resource, t.Names) {
				subjects = append(subjects, subject{t.Ref, t.Kind})
			}
		}
	}
	var out []verdict.Finding
	for _, b := range subjects {
		if len(internet) == 0 {
			out = append(out, ruleFinding(r, "internet", KindNoPublicPath, b.ref, verdict.Allow, "no subnet has a route to an internet gateway"))
			continue
		}
		var allows, unknowns []string
		for _, f := range e.findings {
			if f.Kind != verdict.KindIdentity || f.Resource != b.ref {
				continue
			}
			switch f.Result {
			case verdict.Allow:
				allows = append(allows, "finding:"+f.ID)
			case verdict.Unknown:
				unknowns = append(unknowns, "finding:"+f.ID)
			}
		}
		var routes []string
		for _, s := range internet {
			routes = append(routes, "subnet:"+s.Subnet, "route:"+s.Route)
		}
		switch {
		case len(allows) > 0:
			out = append(out, ruleFinding(r, "internet", KindNoPublicPath, b.ref, verdict.Deny, append(routes, allows...)...))
		case len(unknowns) > 0:
			out = append(out, ruleFinding(r, "internet", KindNoPublicPath, b.ref, verdict.Unknown, append(routes, unknowns...)...))
		default:
			out = append(out, ruleFinding(r, "internet", KindNoPublicPath, b.ref, verdict.Allow, append(routes, "no principal is allowed to use the "+b.what)...))
		}
	}
	return out
}

// ---- ban_cross_account_principal: one finding per matching resource ----

func (e *evaluator) planAccounts() map[string]bool {
	accts := map[string]bool{}
	for _, r := range e.g.Resources {
		if r.Change == "delete" {
			continue
		}
		switch r.Type {
		case graph.TypeIAMRole, graph.TypeS3Bucket, graph.TypeKMSKey, graph.TypeSecret, graph.TypeDynamoDBTable:
			if r.AccountID != "" {
				accts[r.AccountID] = true
			}
			if a := policy.AccountOf(r.ARN); a != "" && r.Type == graph.TypeIAMRole {
				accts[a] = true
			}
		}
	}
	return accts
}

// banCrossAccount: a policy Allow that names a principal outside the plan's accounts, or anyone
// ("*"), denies. An outsider only under a Condition the review cannot decide, a placeholder, or
// NotPrincipal is unknown. If the plan's own account cannot be told (no role, bucket, key, secret,
// or table carries one), an AWS principal cannot be called inside or outside, so the result is unknown.
//
// The rule judges bucket policies by `bucket` (every bucket when none of bucket/resource/role is
// given, as before), the policies of keys, secrets, and tables by `resource`, and IAM role trust
// policies (`AssumeRolePolicy`) by `role`. A key matches by its alias or its id; a role matches by
// its name or ARN.
func (e *evaluator) banCrossAccount(r Rule) []verdict.Finding {
	accts := e.planAccounts()
	var out []verdict.Finding
	judge := func(subject, ref, what string, policies [][]policy.Statement, unreadable []string) {
		var denies, unknowns []string
		unknowns = append(unknowns, unreadable...)
		for _, sts := range policies {
			for _, s := range sts {
				if s.Effect != "Allow" {
					continue
				}
				d, u := e.outsiders(s, accts)
				denies = append(denies, d...)
				unknowns = append(unknowns, u...)
			}
		}
		switch {
		case len(denies) > 0:
			out = append(out, ruleFinding(r, subject, KindBanCrossAccount, ref, verdict.Deny, uniqSorted(denies)...))
		case len(unknowns) > 0:
			out = append(out, ruleFinding(r, subject, KindBanCrossAccount, ref, verdict.Unknown, uniqSorted(unknowns)...))
		default:
			out = append(out, ruleFinding(r, subject, KindBanCrossAccount, ref, verdict.Allow, "no "+what+" allows a principal outside the plan's accounts"))
		}
	}

	if r.Bucket != "" || (r.Resource == "" && r.Role == "") {
		pattern := r.Bucket
		if pattern == "" {
			pattern = "*"
		}
		for _, b := range e.matching(pattern) {
			var policies [][]policy.Statement
			var unreadable []string
			for _, res := range e.g.Resources {
				if res.Change == "delete" || res.Type != graph.TypeS3BucketPolicy || res.Bucket != b.name {
					continue
				}
				sts, err := policy.Parse(res.Policy, res.Address)
				if err != nil {
					unreadable = append(unreadable, "unreadable-policy:"+res.Address)
					continue
				}
				policies = append(policies, sts)
			}
			judge("bucket-policy", b.arn, "bucket policy", policies, unreadable)
		}
	}
	if r.Resource != "" {
		for _, t := range e.targets {
			if t.Kind == identity.KindBucket || !matchesAny(r.Resource, t.Names) {
				continue
			}
			var unreadable []string
			for _, addr := range t.UnreadablePolicies {
				unreadable = append(unreadable, "unreadable-policy:"+addr)
			}
			judge(t.Kind+"-policy", t.Ref, t.Kind+" policy", [][]policy.Statement{t.Statements}, unreadable)
		}
	}
	if r.Role != "" {
		for _, res := range e.g.Resources {
			if res.Change == "delete" || res.Type != graph.TypeIAMRole {
				continue
			}
			var names []string
			for _, n := range []string{res.Name, res.ARN} {
				if n != "" {
					names = append(names, n)
				}
			}
			if !matchesAny(r.Role, names) {
				continue
			}
			ref := graph.FirstNonEmpty(res.ARN, "role:"+res.Name, res.Address)
			var policies [][]policy.Statement
			var unreadable []string
			if len(res.AssumeRolePolicy) > 0 {
				sts, err := policy.Parse(res.AssumeRolePolicy, res.Address)
				if err != nil {
					unreadable = append(unreadable, "unreadable-policy:"+res.Address)
				} else {
					policies = append(policies, sts)
				}
			}
			judge("role-trust-policy", ref, "role trust policy", policies, unreadable)
		}
	}
	return out
}

// outsiders lists the principals a statement lets in from outside the plan's accounts. A Condition
// is decided only from the closed set of facts the graph holds: for a named principal, its account.
// A Condition that is proved false means the statement does not let the principal in.
func (e *evaluator) outsiders(s policy.Statement, accts map[string]bool) (denies, unknowns []string) {
	ref := s.Ref()
	add := func(m policy.Match, what, account string) {
		if m == policy.Yes {
			m = s.AppliesWith(policy.Facts{PrincipalAccount: account}, policy.Yes)
		}
		switch m {
		case policy.Yes:
			denies = append(denies, ref+":"+what)
		case policy.Maybe:
			unknowns = append(unknowns, ref+":"+what)
		}
	}
	if s.NotPrincipal {
		add(policy.Maybe, "NotPrincipal", "")
	}
	if s.AnyPrincipal {
		add(policy.Yes, "*", "")
	}
	for _, p := range s.AWS {
		acct := policy.AccountOfPrincipal(p)
		switch {
		case p == "*":
			add(policy.Yes, "*", "")
		case strings.Contains(p, "${"):
			add(policy.Maybe, p, "")
		case acct == "":
			add(policy.Maybe, p, "") // an unrecognized principal form
		case len(accts) == 0:
			add(policy.Maybe, p, "") // the plan's own account is not known
		case !accts[acct]:
			add(policy.Yes, p, acct)
		}
	}
	return denies, unknowns
}

// ---- allow_principal_action: one finding per matching resource ----

// principalAction: for each resource the action is for (a bucket, key, secret, or table) whose name
// matches, any principal outside the allowed pattern that has an allow for the action denies; one the
// review could not decide is unknown. A key matches by its alias or its id.
func (e *evaluator) principalAction(r Rule) []verdict.Finding {
	pattern := graph.FirstNonEmpty(r.Resource, r.Bucket)
	kind := identity.KindOfAction(r.Action)
	if !inActions(r.Action) || kind == "" {
		// The action is valid in the rule file but the engine does not evaluate it. A rule that
		// produces no finding would pass silently, so it is unknown, which fails.
		return []verdict.Finding{ruleFinding(r, r.Principal, r.Action, pattern, verdict.Unknown, "action-not-evaluated:"+r.Action)}
	}
	var out []verdict.Finding
	for _, t := range e.targets {
		if t.Kind != kind || !matchesAny(pattern, t.Names) {
			continue
		}
		var denies, unknowns []string
		considered := 0
		for _, f := range e.findings {
			if f.Kind != verdict.KindIdentity || f.Resource != t.Ref || f.Action != r.Action {
				continue
			}
			considered++
			if matchPattern(r.Principal, f.Subject) {
				continue
			}
			switch f.Result {
			case verdict.Allow:
				denies = append(denies, "finding:"+f.ID)
			case verdict.Unknown:
				unknowns = append(unknowns, "finding:"+f.ID)
			}
		}
		subject, action := r.Principal, r.Action
		switch {
		case len(denies) > 0:
			out = append(out, ruleFinding(r, subject, action, t.Ref, verdict.Deny, denies...))
		case len(unknowns) > 0:
			out = append(out, ruleFinding(r, subject, action, t.Ref, verdict.Unknown, unknowns...))
		default:
			out = append(out, ruleFinding(r, subject, action, t.Ref, verdict.Allow, fmt.Sprintf("%d principal(s) considered; none outside the pattern is allowed", considered)))
		}
	}
	return out
}

func matchesAny(pattern string, names []string) bool {
	for _, n := range names {
		if matchPattern(pattern, n) {
			return true
		}
	}
	return false
}

func inActions(a string) bool {
	for _, kind := range []string{identity.KindBucket, identity.KindKey, identity.KindSecret, identity.KindTable} {
		for _, x := range identity.ActionsFor(kind) {
			if x == a {
				return true
			}
		}
	}
	return false
}

func sortedCopy(in []string) []string {
	out := append([]string{}, in...)
	sort.Strings(out)
	return out
}

func uniqSorted(in []string) []string {
	m := map[string]bool{}
	for _, s := range in {
		m[s] = true
	}
	out := make([]string, 0, len(m))
	for s := range m {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// ---- require_path: one finding per matching subnet ----

// requirePath: every subnet that matches the pattern must be proved to reach the service. A path
// finding that is unreachable denies; one that is unknown is unknown. A pattern that matches no
// subnet cannot be proved, so it is unknown too, and fails.
func (e *evaluator) requirePath(r Rule) []verdict.Finding {
	action := "reach-" + r.Service
	var out []verdict.Finding
	for _, f := range e.findings {
		if f.Kind != verdict.KindPath || f.Action != action || !matchPattern(r.Subnet, f.Subject) {
			continue
		}
		result := verdict.Unknown
		switch {
		case f.Proves(verdict.Reachable):
			result = verdict.Allow
		case f.Result == verdict.Unreachable:
			result = verdict.Deny
		}
		out = append(out, ruleFinding(r, f.Subject, KindRequirePath, f.ID, result, "finding:"+f.ID))
	}
	if len(out) == 0 {
		return []verdict.Finding{ruleFinding(r, r.Subnet, KindRequirePath, "path:"+r.Subnet+":"+action, verdict.Unknown, "no-subnet-matches:"+r.Subnet)}
	}
	return out
}
