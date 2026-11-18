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

// Layers. Evidence entries are "<layer>:<statement sid or policy address>", so a finding says
// which layer decided it.
const (
	LayerIdentity = "identity"
	LayerBucket   = "bucket"
	LayerBoundary = "boundary"
	LayerSCP      = "scp"
)

const (
	implicitDeny  = "implicit-deny"
	scpNotApplied = LayerSCP + ":not-applied"
)

type bucket struct {
	name string
	arn  string
	pol  []policy.Statement
}

type role struct {
	node       graph.Resource
	subject    string
	statements []policy.Statement // identity policies, inline and managed
	unresolved []string           // managed policy ARNs that are not in the graph

	hasBoundary        bool
	boundary           []policy.Statement
	boundaryUnresolved string // boundary ARN that is not in the graph
}

// EvaluateS3 evaluates every role and every principal named in a bucket policy against every
// bucket, for each action in S3Actions. A resource the plan deletes is not part of the result.
//
// For a role, four layers are applied:
//   - identity: the role's policies. A role needs an Allow here, or it is denied.
//   - bucket: the bucket policy. An explicit Deny denies; an Allow is evidence only.
//   - boundary: the role's permissions boundary, when it has one. It must also Allow.
//   - scp: g.SCP, when the user passed an SCP file. An explicit Deny denies. If the file has any
//     Allow statement it is an allow-list and must Allow too; a file of Denies only is a deny-list.
//     Without a file the SCP layer is not applied, and every role finding says so.
//
// An explicit Deny in any layer denies. For any other principal named in a bucket policy
// (another account, or "*"), only the bucket policy is applied, because that principal's
// identity policy, boundary, and SCPs are not in the graph.
//
// A statement that could apply but cannot be decided offline (a Condition, an unresolved value,
// or a resource pattern covering only part of the objects) makes the result unknown.
func EvaluateS3(g *graph.Graph) ([]verdict.Finding, error) {
	var buckets []bucket
	bucketPolicies := map[string][]policy.Statement{}
	identity := map[string][]policy.Statement{} // role name or ARN -> statements
	managed := map[string][]policy.Statement{}  // managed policy ARN -> statements
	attach := map[string][]string{}             // role name or ARN -> managed policy ARNs
	var roles []role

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
			bucketPolicies[r.Bucket] = append(bucketPolicies[r.Bucket], st...)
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

	var scp []policy.Statement
	if len(g.SCP) > 0 {
		var err error
		if scp, err = policy.Parse(g.SCP, "scp"); err != nil {
			return nil, err
		}
	}
	scpApplied := len(g.SCP) > 0
	scpAllowList := false
	for _, s := range scp {
		if s.Effect == "Allow" {
			scpAllowList = true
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
			buckets = append(buckets, bucket{name: r.Name, arn: arn, pol: bucketPolicies[r.Name]})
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
			if r.PermissionsBoundary != "" {
				ro.hasBoundary = true
				if m, ok := managed[r.PermissionsBoundary]; ok {
					ro.boundary = m
				} else {
					ro.boundaryUnresolved = r.PermissionsBoundary
				}
			}
			roles = append(roles, ro)
		}
	}

	cfg := layers{scp: scp, scpApplied: scpApplied, scpAllowList: scpAllowList}
	var out []verdict.Finding
	for _, b := range buckets {
		known := map[string]bool{}
		for _, ro := range roles {
			if ro.node.ARN != "" {
				known[ro.node.ARN] = true
			}
			for _, a := range S3Actions {
				out = append(out, cfg.evalRole(ro, b, a))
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

type layers struct {
	scp          []policy.Statement
	scpApplied   bool
	scpAllowList bool
}

// layerResult is what one layer says about one request. Refs carry the layer name.
type layerResult struct {
	name       string
	denyYes    []string
	denyMaybe  []string
	allowYes   []string
	allowMaybe []string
	unresolved []string // reasons the layer cannot be evaluated
}

func (l layerResult) ref(s policy.Statement) string { return l.name + ":" + s.Ref() }

// evalLayer applies statements to a request. principal is nil for layers with no Principal element.
func evalLayer(name string, sts []policy.Statement, action, res string, principal *string) layerResult {
	l := layerResult{name: name}
	for _, s := range sts {
		ms := []policy.Match{s.Action(action), s.Resource(res)}
		if principal != nil {
			ms = append(ms, s.Principal(*principal))
		}
		m := s.Applies(ms...)
		switch {
		case s.Effect == "Deny" && m == policy.Yes:
			l.denyYes = append(l.denyYes, l.ref(s))
		case s.Effect == "Deny" && m == policy.Maybe:
			l.denyMaybe = append(l.denyMaybe, l.ref(s))
		case s.Effect == "Allow" && m == policy.Yes:
			l.allowYes = append(l.allowYes, l.ref(s))
		case s.Effect == "Allow" && m == policy.Maybe:
			l.allowMaybe = append(l.allowMaybe, l.ref(s))
		}
	}
	return l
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
		Evidence: uniq(evidence),
	}
}

func (c layers) evalRole(ro role, b bucket, action string) verdict.Finding {
	res := resourceFor(b, action)
	arn := ro.node.ARN

	id := evalLayer(LayerIdentity, ro.statements, action, res, nil)
	for _, a := range ro.unresolved {
		id.unresolved = append(id.unresolved, "attachment:"+a)
	}
	bk := evalLayer(LayerBucket, b.pol, action, res, &arn)

	// Layers that must Allow: identity always; boundary when the role has one; scp when it is an allow-list.
	required := []layerResult{id}
	all := []layerResult{id, bk}
	if ro.hasBoundary {
		bd := evalLayer(LayerBoundary, ro.boundary, action, res, nil)
		if ro.boundaryUnresolved != "" {
			bd.unresolved = append(bd.unresolved, "unresolved:"+ro.boundaryUnresolved)
		}
		required = append(required, bd)
		all = append(all, bd)
	}
	if c.scpApplied {
		sc := evalLayer(LayerSCP, c.scp, action, res, nil)
		all = append(all, sc)
		if c.scpAllowList {
			required = append(required, sc)
		}
	}

	var evidence []string
	notApplied := func() {
		if !c.scpApplied {
			evidence = append(evidence, scpNotApplied)
		}
	}
	done := func(result string, ev []string) verdict.Finding {
		evidence = append(ev, evidence...)
		notApplied()
		return finding(ro.subject, action, b, result, evidence...)
	}

	var denyYes, denyMaybe []string
	for _, l := range all {
		denyYes = append(denyYes, l.denyYes...)
		denyMaybe = append(denyMaybe, l.denyMaybe...)
	}
	if len(denyYes) > 0 {
		return done(verdict.Deny, denyYes)
	}

	// A required layer with no Allow at all, and nothing undecided, is a proved deny.
	var missing, undecided []string
	for _, l := range required {
		switch {
		case len(l.allowYes) > 0:
		case len(l.allowMaybe) > 0 || len(l.unresolved) > 0:
			undecided = append(undecided, l.allowMaybe...)
			for _, u := range l.unresolved {
				undecided = append(undecided, l.name+":"+u)
			}
		default:
			missing = append(missing, l.name+":"+implicitDeny)
		}
	}
	if len(missing) > 0 {
		return done(verdict.Deny, missing)
	}
	if len(denyMaybe) > 0 {
		return done(verdict.Unknown, denyMaybe)
	}
	if len(undecided) > 0 {
		return done(verdict.Unknown, undecided)
	}

	var ev []string
	for _, l := range all {
		ev = append(ev, l.allowYes...)
	}
	return done(verdict.Allow, ev)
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
	l := layerResult{name: LayerBucket}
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
			l.denyYes = append(l.denyYes, l.ref(s))
		case s.Effect == "Deny" && m == policy.Maybe:
			l.denyMaybe = append(l.denyMaybe, l.ref(s))
		case s.Effect == "Allow" && m == policy.Yes:
			l.allowYes = append(l.allowYes, l.ref(s))
		case s.Effect == "Allow" && m == policy.Maybe:
			l.allowMaybe = append(l.allowMaybe, l.ref(s))
		}
	}
	switch {
	case len(l.denyYes) > 0:
		return finding(principal, action, b, verdict.Deny, l.denyYes...)
	case len(l.denyMaybe) > 0:
		return finding(principal, action, b, verdict.Unknown, l.denyMaybe...)
	case len(l.allowYes) > 0:
		return finding(principal, action, b, verdict.Allow, l.allowYes...)
	case len(l.allowMaybe) > 0:
		return finding(principal, action, b, verdict.Unknown, l.allowMaybe...)
	}
	return finding(principal, action, b, verdict.Deny, LayerBucket+":"+implicitDeny)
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
