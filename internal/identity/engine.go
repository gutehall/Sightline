// Package identity answers whether a principal can call an action on a resource, from the graph.
// It covers S3 buckets, and the v2 data plane: KMS keys, Secrets Manager secrets, and DynamoDB tables.
package identity

import (
	"fmt"
	"sort"
	"strings"

	"github.com/gutehall/Sightline/internal/graph"
	"github.com/gutehall/Sightline/internal/policy"
	"github.com/gutehall/Sightline/internal/verdict"
)

// Actions evaluated for each kind of resource.
var (
	S3Actions       = []string{"s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:ListBucket"}
	KMSActions      = []string{"kms:Decrypt", "kms:Encrypt", "kms:GenerateDataKey"}
	SecretsActions  = []string{"secretsmanager:GetSecretValue"}
	DynamoDBActions = []string{"dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:DeleteItem", "dynamodb:Query", "dynamodb:Scan"}
)

// Kinds of resource. The kind is also the evidence layer name of the resource's own policy.
const (
	KindBucket = "bucket"
	KindKey    = "key"
	KindSecret = "secret"
	KindTable  = "table"
)

// Evidence layers. Evidence entries are "<layer>:<statement sid or policy address>", so a finding
// says which layer decided it. The resource's own policy is the bucket, key, secret, or table layer.
const (
	LayerIdentity = "identity"
	LayerBoundary = "boundary"
	LayerSCP      = "scp"
	LayerSession  = "session"
	LayerRCP      = "rcp"
)

const (
	implicitDeny  = "implicit-deny"
	policyAbsent  = "policy-absent"
	scpNotApplied = LayerSCP + ":not-applied"
	sessionNA     = LayerSession + ":not-applied"
	rcpNA         = LayerRCP + ":not-applied"
)

// Options are the local policy files a review is given beside the plan. An empty one is not applied,
// and every finding says so. The SCP is on the graph (g.SCP).
//
// SCPs and RCPs stack: each file is one layer (decision 0008). g.SCP and ResourceControlPolicy are the
// first layer of each, and SCPs and RCPs hold the layers after them. SessionPolicy applies to every
// role; a SessionBinding applies to the role it names.
type Options struct {
	SessionPolicy         graph.RawPolicy
	ResourceControlPolicy graph.RawPolicy

	SCPs            []graph.RawPolicy
	RCPs            []graph.RawPolicy
	SessionBindings []SessionBinding
}

// SessionBinding is a session policy that applies to one role, named by its name or its ARN.
type SessionBinding struct {
	Role   string
	Policy graph.RawPolicy
}

// Target is a resource the engine judges.
type Target struct {
	Kind  string
	Name  string   // the name findings carry in their id
	Names []string // every name a rule may use for it: a bucket name, a key id and alias, a secret or table name
	Ref   string   // the ARN, or kind:name when the plan does not give one: Finding.Resource

	// Statements are the statements of the resource's own policy: a bucket policy, a key policy, a
	// secret policy, or a table policy. Empty when the plan gives none.
	Statements []policy.Statement
	// UnreadablePolicies lists addresses of resource policies that failed to parse.
	UnreadablePolicies []string
}

// ActionsFor returns the actions evaluated for a kind of resource.
func ActionsFor(kind string) []string {
	switch kind {
	case KindBucket:
		return S3Actions
	case KindKey:
		return KMSActions
	case KindSecret:
		return SecretsActions
	case KindTable:
		return DynamoDBActions
	}
	return nil
}

// KindOfAction returns the kind of resource an action is for.
func KindOfAction(action string) string {
	switch {
	case strings.HasPrefix(action, "s3:"):
		return KindBucket
	case strings.HasPrefix(action, "kms:"):
		return KindKey
	case strings.HasPrefix(action, "secretsmanager:"):
		return KindSecret
	case strings.HasPrefix(action, "dynamodb:"):
		return KindTable
	}
	return ""
}

// target is a Target with what the engine needs to judge it.
type target struct {
	Target
	arn       string
	region    string
	account   string
	pol       []policy.Statement
	hasPolicy bool
	family    string // the request resource when the plan gives no ARN
}

type role struct {
	node       graph.Resource
	subject    string
	statements []policy.Statement
	unresolved []string

	hasBoundary        bool
	boundary           []policy.Statement
	boundaryUnresolved string
}

// Targets lists the resources the engine judges, in graph order. If any resource policy fails to
// parse, Targets still returns all targets, records the unreadable policy addresses on each affected
// target, and returns the first parse error.
func Targets(g *graph.Graph) ([]Target, error) {
	ts, err := buildTargetsLenient(g)
	out := make([]Target, len(ts))
	for i, t := range ts {
		out[i] = t.Target
		out[i].Statements = t.pol
	}
	return out, err
}

func buildTargets(g *graph.Graph) ([]target, error) {
	ts, err := buildTargetsLenient(g)
	if err != nil {
		return nil, err
	}
	return ts, nil
}

func buildTargetsLenient(g *graph.Graph) ([]target, error) {
	bucketPolicies := map[string][]policy.Statement{}
	bucketUnreadable := map[string][]string{}
	var firstErr error
	for _, r := range g.Resources {
		if r.Change == "delete" || r.Type != graph.TypeS3BucketPolicy {
			continue
		}
		st, err := policy.Parse(r.Policy, r.Address)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			bucketUnreadable[r.Bucket] = append(bucketUnreadable[r.Bucket], r.Address)
			continue
		}
		bucketPolicies[r.Bucket] = append(bucketPolicies[r.Bucket], st...)
	}

	var out []target
	for _, r := range g.Resources {
		if r.Change == "delete" {
			continue
		}
		switch r.Type {
		case graph.TypeS3Bucket:
			arn := r.ARN
			if arn == "" {
				arn = "arn:aws:s3:::" + r.Name
			}
			out = append(out, target{
				Target: Target{
					Kind:               KindBucket,
					Name:               r.Name,
					Names:              []string{r.Name},
					Ref:                arn,
					UnreadablePolicies: bucketUnreadable[r.Name],
				},
				arn:       arn,
				region:    r.Region,
				account:   r.AccountID,
				pol:       bucketPolicies[r.Name],
				hasPolicy: true,
			})
		case graph.TypeKMSKey, graph.TypeSecret, graph.TypeDynamoDBTable:
			t, err := dataTarget(r)
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				t.UnreadablePolicies = append(t.UnreadablePolicies, r.Address)
			}
			out = append(out, t)
		}
	}
	return out, firstErr
}

func dataTarget(r graph.Resource) (target, error) {
	t := target{arn: r.ARN, region: r.Region, account: r.AccountID}
	switch r.Type {
	case graph.TypeKMSKey:
		t.Kind = KindKey
		t.Name = firstNonEmpty(r.Name, r.ID, r.Address)
		t.Names = nonEmpty(r.Name, r.ID)
		t.family = "arn:aws:kms:*:*:key/*"
	case graph.TypeSecret:
		t.Kind = KindSecret
		t.Name = firstNonEmpty(r.Name, r.Address)
		t.Names = nonEmpty(r.Name)
		t.family = "arn:aws:secretsmanager:*:*:secret:" + r.Name + "-*"
	case graph.TypeDynamoDBTable:
		t.Kind = KindTable
		t.Name = firstNonEmpty(r.Name, r.Address)
		t.Names = nonEmpty(r.Name)
		t.family = "arn:aws:dynamodb:*:*:table/" + r.Name
	}
	t.Ref = firstNonEmpty(r.ARN, t.Kind+":"+t.Name)
	if len(r.Policy) > 0 {
		st, err := policy.Parse(r.Policy, r.Address)
		if err != nil {
			return t, err
		}
		t.pol, t.hasPolicy = st, true
	}
	return t, nil
}

// requestResource is the ARN a request is made against.
func (t target) requestResource(action string) string {
	if t.Kind == KindBucket {
		if action != "s3:ListBucket" {
			return t.arn + "/*"
		}
		return t.arn
	}
	if t.arn != "" && !strings.Contains(t.arn, "${") {
		return t.arn
	}
	return t.family
}

// Evaluate judges every role, and every principal a resource policy names, against every resource
// in the graph, for each action of the resource. A resource the plan deletes is not part of the result.
//
// For a role, six layers are applied:
//   - identity: the role's policies. A role needs an Allow here, or it is denied.
//   - the resource's own policy (bucket, key, secret, or table). An explicit Deny denies; an Allow is
//     evidence only. A key policy that names the role directly is enough without an identity Allow; one
//     that names only the account root hands the decision to identity. A key with no policy is unknown.
//     A secret or table with no policy uses identity only, and the finding says the policy was absent.
//   - boundary: the role's permissions boundary, when it has one. It must also Allow.
//   - scp: g.SCP. An explicit Deny denies. A file with any Allow is an allow-list and must Allow too.
//   - session: Options.SessionPolicy, when given. It must also Allow, like a boundary.
//   - rcp: Options.ResourceControlPolicy, when given. An explicit Deny denies. A file with any Allow
//     is an allow-list. It applies to the resource, so it also applies to principals named only in a
//     resource policy.
//
// An explicit Deny in any layer denies. A layer with no file is not applied, and every finding says
// so: scp:not-applied, session:not-applied, rcp:not-applied. For any other principal named in a
// resource policy (another account, or "*"), only that policy and the RCP are applied, because that
// principal's identity policy, boundary, SCP, and session policy are not in the graph.
//
// A statement that could apply but cannot be decided offline (a Condition, an unresolved value, or a
// resource pattern covering only part of what is asked about) makes the result unknown.
func Evaluate(g *graph.Graph, o Options) ([]verdict.Finding, error) {
	targets, err := buildTargets(g)
	if err != nil {
		return nil, err
	}

	identity := map[string][]policy.Statement{}
	managed := map[string][]policy.Statement{}
	attach := map[string][]string{}
	for _, r := range g.Resources {
		if r.Change == "delete" {
			continue
		}
		switch r.Type {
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

	var roles []role
	for _, r := range g.Resources {
		if r.Change == "delete" || r.Type != graph.TypeIAMRole {
			continue
		}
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

	cfg := config{}
	if cfg.scp, err = layersOf(LayerSCP, "scp", append([]graph.RawPolicy{g.SCP}, o.SCPs...)); err != nil {
		return nil, err
	}
	if cfg.rcp, err = layersOf(LayerRCP, "resource control policy", append([]graph.RawPolicy{o.ResourceControlPolicy}, o.RCPs...)); err != nil {
		return nil, err
	}
	if len(o.SessionPolicy) > 0 {
		l, err := parseLayer(LayerSession, o.SessionPolicy, "session policy")
		if err != nil {
			return nil, err
		}
		cfg.session = &l
	}
	for _, b := range o.SessionBindings {
		l, err := parseLayer(LayerSession, b.Policy, "session policy")
		if err != nil {
			return nil, err
		}
		if cfg.bound == nil {
			cfg.bound = map[string]policyLayer{}
		}
		cfg.bound[b.Role] = l
	}

	planAccounts := map[string]bool{}
	for _, r := range g.Resources {
		if r.Change == "delete" {
			continue
		}
		if r.AccountID != "" {
			planAccounts[r.AccountID] = true
		}
		if a := policy.AccountOf(r.ARN); a != "" && r.Type == graph.TypeIAMRole {
			planAccounts[a] = true
		}
	}

	var out []verdict.Finding
	for _, t := range targets {
		known := map[string]bool{}
		for _, ro := range roles {
			if ro.node.ARN != "" {
				known[ro.node.ARN] = true
			}
			for _, a := range ActionsFor(t.Kind) {
				out = append(out, cfg.evalRole(ro, t, a))
			}
		}
		for _, p := range externalPrincipals(t, known, planAccounts) {
			for _, a := range ActionsFor(t.Kind) {
				out = append(out, cfg.evalExternal(p, t, a))
			}
		}
	}
	verdict.Sort(out)
	return out, nil
}

// policyLayer is one parsed policy file. An allow-list layer (any Allow statement) must also allow.
type policyLayer struct {
	name      string
	sts       []policy.Statement
	allowList bool
}

func parseLayer(name string, raw graph.RawPolicy, what string) (policyLayer, error) {
	sts, err := policy.Parse(raw, what)
	if err != nil {
		return policyLayer{}, err
	}
	l := policyLayer{name: name, sts: sts}
	for _, s := range sts {
		if s.Effect == "Allow" {
			l.allowList = true
		}
	}
	return l, nil
}

// layersOf parses the files that are given, in order. With several layers the evidence names each one:
// scp:1:<sid>, scp:2:<sid>. With one it stays scp:<sid>.
func layersOf(name, what string, raws []graph.RawPolicy) ([]policyLayer, error) {
	var given []graph.RawPolicy
	for _, r := range raws {
		if len(r) > 0 {
			given = append(given, r)
		}
	}
	var out []policyLayer
	for i, r := range given {
		n, w := name, what
		if len(given) > 1 {
			n, w = fmt.Sprintf("%s:%d", name, i+1), fmt.Sprintf("%s %d", what, i+1)
		}
		l, err := parseLayer(n, r, w)
		if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, nil
}

type config struct {
	scp     []policyLayer
	rcp     []policyLayer
	session *policyLayer           // applies to every role
	bound   map[string]policyLayer // applies to the role it names, by name or ARN
}

// sessionFor returns the session policy that applies to a role: the one bound to it, else the one that
// applies to every role.
func (c config) sessionFor(ro role) (policyLayer, bool) {
	for _, k := range []string{ro.node.Name, ro.node.ARN} {
		if l, ok := c.bound[k]; ok && k != "" {
			return l, true
		}
	}
	if c.session != nil {
		return *c.session, true
	}
	return policyLayer{}, false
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

// requestFacts are the condition facts the graph holds for a request: the account of the principal
// and the region of the resource. The request path (VPC, endpoint) and the source account are not
// part of an identity request, so conditions on them stay undecided.
func requestFacts(principal, resource, region string) policy.Facts {
	var f policy.Facts
	if a := policy.AccountOfPrincipal(principal); a != "" && !strings.Contains(a, "${") {
		f.PrincipalAccount = a
	}
	if region != "" && !strings.ContainsAny(region, "*?$") {
		f.RequestedRegion = region
	} else if p := strings.Split(resource, ":"); len(p) >= 4 && p[0] == "arn" {
		if r := p[3]; r != "" && !strings.ContainsAny(r, "*?$") {
			f.RequestedRegion = r
		}
	}
	return f
}

// evalLayer applies statements to a request. principal is nil for layers with no Principal element.
func evalLayer(name string, sts []policy.Statement, action, res string, principal *string, f policy.Facts) layerResult {
	l := layerResult{name: name}
	for _, s := range sts {
		ms := []policy.Match{s.Action(action), s.Resource(res)}
		if principal != nil {
			ms = append(ms, s.Principal(*principal))
		}
		m := s.AppliesWith(f, ms...)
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

func finding(subject, action string, t target, result string, evidence ...string) verdict.Finding {
	return verdict.Finding{
		ID:       fmt.Sprintf("identity:%s:%s:%s", subject, action, t.Name),
		Kind:     verdict.KindIdentity,
		Subject:  subject,
		Action:   action,
		Resource: t.Ref,
		Result:   result,
		Evidence: uniq(evidence),
	}
}

// markers lists the layers that were not applied, in a fixed order.
func (c config) markers(external, session bool) []string {
	var out []string
	if !external && len(c.scp) == 0 {
		out = append(out, scpNotApplied)
	}
	if !external && !session {
		out = append(out, sessionNA)
	}
	if len(c.rcp) == 0 {
		out = append(out, rcpNA)
	}
	return out
}

func (c config) evalRole(ro role, t target, action string) verdict.Finding {
	res := t.requestResource(action)
	arn := ro.node.ARN
	facts := requestFacts(arn, res, t.region)

	id := evalLayer(LayerIdentity, ro.statements, action, res, nil, facts)
	for _, a := range ro.unresolved {
		id.unresolved = append(id.unresolved, "attachment:"+a)
	}
	rs := evalLayer(t.Kind, t.pol, action, res, &arn, facts)

	required := []layerResult{id}
	all := []layerResult{id, rs}
	if ro.hasBoundary {
		bd := evalLayer(LayerBoundary, ro.boundary, action, res, nil, facts)
		if ro.boundaryUnresolved != "" {
			bd.unresolved = append(bd.unresolved, "unresolved:"+ro.boundaryUnresolved)
		}
		required = append(required, bd)
		all = append(all, bd)
	}
	for _, sc := range c.scp {
		l := evalLayer(sc.name, sc.sts, action, res, nil, facts)
		all = append(all, l)
		if sc.allowList {
			required = append(required, l)
		}
	}
	sess, hasSession := c.sessionFor(ro)
	if hasSession {
		se := evalLayer(LayerSession, sess.sts, action, res, nil, facts)
		required = append(required, se)
		all = append(all, se)
	}
	for _, rcp := range c.rcp {
		rc := evalLayer(rcp.name, rcp.sts, action, res, &arn, facts)
		all = append(all, rc)
		if rcp.allowList {
			required = append(required, rc)
		}
	}

	done := func(result string, ev []string) verdict.Finding {
		return finding(ro.subject, action, t, result, append(ev, c.markers(false, hasSession)...)...)
	}

	var denyYes, denyMaybe []string
	for _, l := range all {
		denyYes = append(denyYes, l.denyYes...)
		denyMaybe = append(denyMaybe, l.denyMaybe...)
	}
	if len(denyYes) > 0 {
		return done(verdict.Deny, denyYes)
	}

	// A key policy decides first. Without one the plan does not say who may use the key.
	// For buckets, secrets, and tables in the same account, a resource policy statement that names
	// the role directly (not only the account root) grants access without an identity Allow
	// (decision 0009).
	var extra []string
	roleAcct := policy.AccountOfPrincipal(arn)
	// An unknown account (the Terraform plan does not carry one for a bucket) is neither same nor
	// cross account: a direct grant then leaves the finding unknown rather than allowing it.
	accountKnown := t.account != "" && roleAcct != ""
	sameAccount := accountKnown && t.account == roleAcct
	switch {
	case t.Kind == KindKey:
		if !t.hasPolicy {
			return done(verdict.Unknown, []string{KindKey + ":" + policyAbsent})
		}
		direct, directMaybe := resourceDirectAllow(KindKey, t.pol, action, res, arn, facts)
		switch {
		case len(direct) > 0:
			// The key policy names the role itself: no identity Allow is needed.
			required = without(required, LayerIdentity)
			extra = direct
		case len(rs.allowYes) == 0 && len(rs.allowMaybe) == 0:
			return done(verdict.Deny, []string{KindKey + ":" + implicitDeny})
		case len(directMaybe) > 0 && len(id.allowYes) == 0:
			// A direct grant under a Condition could make the identity Allow unnecessary.
			id.allowMaybe = append(id.allowMaybe, directMaybe...)
			required = replaceLayer(required, id)
		}
	case (sameAccount || !accountKnown) && len(t.pol) > 0:
		direct, directMaybe := resourceDirectAllow(t.Kind, t.pol, action, res, arn, facts)
		if !accountKnown {
			directMaybe = append(directMaybe, direct...)
			direct = nil
		}
		switch {
		case len(direct) > 0:
			required = without(required, LayerIdentity)
			extra = direct
		case len(directMaybe) > 0 && len(id.allowYes) == 0:
			id.allowMaybe = append(id.allowMaybe, directMaybe...)
			required = replaceLayer(required, id)
		}
	}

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
	ev = append(ev, extra...)
	// A secret or table with no policy used identity only; say so.
	if (t.Kind == KindSecret || t.Kind == KindTable) && !t.hasPolicy {
		ev = append(ev, t.Kind+":"+policyAbsent)
	}
	return done(verdict.Allow, ev)
}

func without(ls []layerResult, name string) []layerResult {
	var out []layerResult
	for _, l := range ls {
		if l.name != name {
			out = append(out, l)
		}
	}
	return out
}

// resourceDirectAllow returns the resource policy statements that Allow the action for a principal
// they name directly (or "*"), as opposed to an account root.
func resourceDirectAllow(kind string, sts []policy.Statement, action, res, arn string, f policy.Facts) (yes, maybe []string) {
	for _, s := range sts {
		if s.Effect != "Allow" {
			continue
		}
		switch s.AppliesWith(f, s.Action(action), s.Resource(res), s.PrincipalDirect(arn)) {
		case policy.Yes:
			yes = append(yes, kind+":"+s.Ref())
		case policy.Maybe:
			maybe = append(maybe, kind+":"+s.Ref())
		}
	}
	return yes, maybe
}

func replaceLayer(ls []layerResult, l layerResult) []layerResult {
	out := append([]layerResult{}, ls...)
	for i := range out {
		if out[i].name == l.name {
			out[i] = l
		}
	}
	return out
}

// externalPrincipals lists principals the resource policy Allows that are not roles in the graph.
func externalPrincipals(t target, known map[string]bool, accounts map[string]bool) []string {
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		// The root of an account in the plan is a delegation to that account's IAM policies, not a
		// principal of its own: the roles in the account are judged through their identity policies.
		if acct := policy.AccountOfPrincipal(p); acct != "" && accounts[acct] && (p == acct || p == "arn:aws:iam::"+acct+":root") {
			return
		}
		if !seen[p] && !known[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, s := range t.pol {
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

func (c config) evalExternal(principal string, t target, action string) verdict.Finding {
	res := t.requestResource(action)
	facts := requestFacts(principal, res, t.region)
	l := layerResult{name: t.Kind}
	apply := func(layer layerResult, sts []policy.Statement) layerResult {
		for _, s := range sts {
			var pm policy.Match
			if principal == "*" {
				// Anyone: only a statement that names everyone applies to everyone.
				pm = policy.No
				if s.AnyPrincipal || policy.ContainsStar(s.AWS) {
					pm = policy.Yes
				}
			} else {
				pm = s.Principal(principal)
			}
			m := s.AppliesWith(facts, s.Action(action), s.Resource(res), pm)
			switch {
			case s.Effect == "Deny" && m == policy.Yes:
				layer.denyYes = append(layer.denyYes, layer.ref(s))
			case s.Effect == "Deny" && m == policy.Maybe:
				layer.denyMaybe = append(layer.denyMaybe, layer.ref(s))
			case s.Effect == "Allow" && m == policy.Yes:
				layer.allowYes = append(layer.allowYes, layer.ref(s))
			case s.Effect == "Allow" && m == policy.Maybe:
				layer.allowMaybe = append(layer.allowMaybe, layer.ref(s))
			}
		}
		return layer
	}
	l = apply(l, t.pol)
	var rcs []layerResult
	for _, r := range c.rcp {
		rcs = append(rcs, apply(layerResult{name: r.name}, r.sts))
	}
	mk := c.markers(true, false)

	denyYes := append([]string{}, l.denyYes...)
	denyMaybe := append([]string{}, l.denyMaybe...)
	var allowYes []string
	for _, rc := range rcs {
		denyYes = append(denyYes, rc.denyYes...)
		denyMaybe = append(denyMaybe, rc.denyMaybe...)
		allowYes = append(allowYes, rc.allowYes...)
	}
	switch {
	case len(denyYes) > 0:
		return finding(principal, action, t, verdict.Deny, append(denyYes, mk...)...)
	case len(denyMaybe) > 0:
		return finding(principal, action, t, verdict.Unknown, append(denyMaybe, mk...)...)
	case len(l.allowYes) > 0:
		// An RCP allow-list must also allow.
		for i, rc := range rcs {
			if c.rcp[i].allowList && len(rc.allowYes) == 0 {
				if len(rc.allowMaybe) > 0 {
					return finding(principal, action, t, verdict.Unknown, append(rc.allowMaybe, mk...)...)
				}
				return finding(principal, action, t, verdict.Deny, append([]string{rc.name + ":" + implicitDeny}, mk...)...)
			}
		}
		return finding(principal, action, t, verdict.Allow, append(append(l.allowYes, allowYes...), mk...)...)
	case len(l.allowMaybe) > 0:
		return finding(principal, action, t, verdict.Unknown, append(l.allowMaybe, mk...)...)
	}
	return finding(principal, action, t, verdict.Deny, append([]string{t.Kind + ":" + implicitDeny}, mk...)...)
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

func nonEmpty(vs ...string) []string {
	var out []string
	for _, v := range vs {
		if strings.TrimSpace(v) != "" {
			out = append(out, v)
		}
	}
	return out
}
