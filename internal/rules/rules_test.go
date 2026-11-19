package rules

import (
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/gutehall/Sightline/internal/graph"
	"github.com/gutehall/Sightline/internal/identity"
	"github.com/gutehall/Sightline/internal/loader"
	"github.com/gutehall/Sightline/internal/path"
	"github.com/gutehall/Sightline/internal/verdict"
)

var update = flag.Bool("update", false, "rewrite golden verdicts")

const (
	fixtures = "../../test/fixtures"
	golden   = "../../test/golden"
)

// ---- loading ----

func TestFixtureRuleFilesLoadInBothFormatsAndAgree(t *testing.T) {
	y, err := Load(filepath.Join(fixtures, "rules", "architect.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	j, err := Load(filepath.Join(fixtures, "rules", "architect.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(y, j) || len(y) != 4 {
		t.Fatalf("yaml %+v\njson %+v", y, j)
	}
	want := Rule{ID: "app-reads", Kind: KindAllowPrincipalOn, Principal: "arn:aws:iam::111111111111:role/app", Action: "s3:GetObject", Bucket: "sightline-data"}
	if !reflect.DeepEqual(y[3], want) {
		t.Fatalf("rule = %+v", y[3])
	}
}

func TestEmptyRuleListIsValid(t *testing.T) {
	rs, err := Load(filepath.Join(fixtures, "rules", "empty.json"))
	if err != nil || len(rs) != 0 {
		t.Fatalf("rs=%v err=%v", rs, err)
	}
}

func TestMissingFileIsAFileErrorNotAnInvalidRuleFile(t *testing.T) {
	_, err := Load("does-not-exist.yaml")
	if err == nil || errors.Is(err, ErrInvalid) {
		t.Fatalf("err = %v", err)
	}
}

func TestInvalidRuleFilesAreRejectedBeforeAnyRuleIsJudged(t *testing.T) {
	akia := "AKIA" + "IOSFODNN7EXAMPLE"
	for name, doc := range map[string]string{
		"empty file":          "",
		"not yaml":            "a: [unclosed",
		"a list":              "- a\n- b\n",
		"no version":          `{"rules":[]}`,
		"wrong version":       `{"version":2,"rules":[]}`,
		"no rules":            `{"version":1}`,
		"unknown top field":   `{"version":1,"rules":[],"extra":true}`,
		"unknown rule kind":   `{"version":1,"rules":[{"id":"x","kind":"shell","command":"ls"}]}`,
		"unknown rule field":  `{"version":1,"rules":[{"id":"x","kind":"no_public_path","bucket":"a","run":"ls"}]}`,
		"missing bucket":      `{"version":1,"rules":[{"id":"x","kind":"no_public_path"}]}`,
		"mid wildcard":        `{"version":1,"rules":[{"id":"x","kind":"no_public_path","bucket":"a*b"}]}`,
		"leading wildcard":    `{"version":1,"rules":[{"id":"x","kind":"no_public_path","bucket":"*a"}]}`,
		"bad region":          `{"version":1,"rules":[{"id":"x","kind":"allowed_regions","regions":["mars"]}]}`,
		"no regions":          `{"version":1,"rules":[{"id":"x","kind":"allowed_regions","regions":[]}]}`,
		"non s3 action":       `{"version":1,"rules":[{"id":"x","kind":"allow_principal_action","principal":"p","action":"ec2:Run","bucket":"b"}]}`,
		"duplicate rule ids":  `{"version":1,"rules":[{"id":"x","kind":"no_public_path","bucket":"a"},{"id":"x","kind":"no_public_path","bucket":"b"}]}`,
		"secret in a rule id": `{"version":1,"rules":[{"id":"` + akia + `","kind":"no_public_path","bucket":"a"}]}`,
		"secret in a pattern": `{"version":1,"rules":[{"id":"x","kind":"no_public_path","bucket":"` + akia + `"}]}`,
		"non string key":      "1: a\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(doc))
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("err = %v, want ErrInvalid", err)
			}
			if strings.Contains(err.Error(), "AKIA") {
				t.Fatalf("the error quotes the secret: %v", err)
			}
		})
	}
}

func TestValidationErrorNamesWhereNotWhat(t *testing.T) {
	_, err := Parse([]byte(`{"version":1,"rules":[{"id":"x","kind":"no_public_path","bucket":"a*b"}]}`))
	if err == nil || !strings.Contains(err.Error(), "/rules/0") {
		t.Fatalf("err = %v", err)
	}
}

// ---- fixtures through the whole pipeline ----

func tf(t *testing.T, name string) *graph.Graph {
	t.Helper()
	g, _, err := loader.LoadTerraformPlan(filepath.Join(fixtures, name, "plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func judge(t *testing.T, g *graph.Graph, rs []Rule) []verdict.Finding {
	t.Helper()
	idf, err := identity.Evaluate(g, identity.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return Apply(rs, g, append(idf, path.EvaluateS3Reach(g)...))
}

func fixtureRules(t *testing.T) []Rule {
	t.Helper()
	rs, err := Load(filepath.Join(fixtures, "rules", "architect.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

func byRule(fs []verdict.Finding) map[string]verdict.Finding {
	m := map[string]verdict.Finding{}
	for _, f := range fs {
		m[f.RuleID] = f
	}
	return m
}

func TestPassingFixtureSatisfiesEveryRule(t *testing.T) {
	fs := judge(t, tf(t, "passing"), fixtureRules(t))
	if len(fs) != 4 {
		t.Fatalf("findings = %d, want 4: %+v", len(fs), fs)
	}
	for _, f := range fs {
		if !Passed(f) || f.Kind != verdict.KindRule || f.RuleID == "" {
			t.Fatalf("%+v", f)
		}
	}
	if len(Failed(fs)) != 0 {
		t.Fatalf("failed = %+v", Failed(fs))
	}
}

func TestFailingFixtureFailsRulesAndTheFindingCarriesTheRuleID(t *testing.T) {
	fs := judge(t, tf(t, "failing"), fixtureRules(t))
	m := byRule(fs)
	if m["eu-only"].Result != verdict.Allow {
		t.Fatalf("eu-only: %+v", m["eu-only"])
	}
	for _, id := range []string{"no-public-data", "no-cross-account", "app-reads"} {
		f := m[id]
		if f.Result != verdict.Deny || f.RuleID != id || Passed(f) {
			t.Fatalf("%s: %+v", id, f)
		}
	}
	if got := len(Failed(fs)); got != 3 {
		t.Fatalf("failed = %d, want 3", got)
	}
	if ev := m["no-cross-account"].Evidence; !reflect.DeepEqual(ev, []string{"AllowOtherAccount:arn:aws:iam::222222222222:root"}) {
		t.Fatalf("evidence = %v", ev)
	}
	if ev := m["app-reads"].Evidence; !reflect.DeepEqual(ev, []string{"finding:identity:arn:aws:iam::222222222222:root:s3:GetObject:sightline-data"}) {
		t.Fatalf("evidence = %v", ev)
	}
}

func TestChangeSetAndCDKPassTheSameRules(t *testing.T) {
	opts := loader.CFNOptions{AccountID: "111111111111", Region: "eu-north-1"}
	cfn, _, err := loader.LoadCloudFormationChangeSet(filepath.Join(fixtures, "cloudformation/passing/changeset.json"), filepath.Join(fixtures, "cloudformation/passing/template.json"), opts)
	if err != nil {
		t.Fatal(err)
	}
	cdk, _, err := loader.LoadCDKSynth(filepath.Join(fixtures, "cdk/passing"), loader.CFNOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for name, g := range map[string]*graph.Graph{"change set": cfn, "cdk": cdk} {
		fs := judge(t, g, fixtureRules(t))
		if len(Failed(fs)) != 0 || len(fs) != 4 {
			t.Fatalf("%s: %+v", name, fs)
		}
	}
	// A CloudFormation failing change set fails the same rules.
	bad, _, err := loader.LoadCloudFormationChangeSet(filepath.Join(fixtures, "cloudformation/failing/changeset.json"), filepath.Join(fixtures, "cloudformation/failing/template.json"), opts)
	if err != nil {
		t.Fatal(err)
	}
	m := byRule(judge(t, bad, fixtureRules(t)))
	for _, id := range []string{"no-public-data", "no-cross-account", "app-reads"} {
		if m[id].Result != verdict.Deny {
			t.Fatalf("%s: %+v", id, m[id])
		}
	}
}

func TestApplyDoesNotChangeItsInput(t *testing.T) {
	g := tf(t, "failing")
	idf, _ := identity.Evaluate(g, identity.Options{})
	before, _ := json.Marshal(idf)
	Apply(fixtureRules(t), g, idf)
	after, _ := json.Marshal(idf)
	if string(before) != string(after) {
		t.Fatal("Apply changed the findings it was given")
	}
}

func TestEmptyRuleListGivesNoRuleFindings(t *testing.T) {
	if fs := judge(t, tf(t, "failing"), nil); len(fs) != 0 {
		t.Fatalf("%+v", fs)
	}
}

// ---- allowed_regions ----

func regionGraph(rs ...graph.Resource) *graph.Graph {
	return &graph.Graph{Version: 1, Source: graph.Source{Kind: "terraform"}, Resources: rs}
}

func TestAllowedRegions(t *testing.T) {
	r := []Rule{{ID: "eu", Kind: KindAllowedRegions, Regions: []string{"eu-north-1", "eu-west-1"}}}
	bucket := func(region string) graph.Resource {
		return graph.Resource{Address: "b", Type: graph.TypeS3Bucket, Name: "b", Region: region}
	}
	subnet := func(az string) graph.Resource {
		return graph.Resource{Address: "s", Type: graph.TypeSubnet, ID: "s", AvailabilityZone: az}
	}
	endpoint := func(svc string) graph.Resource {
		return graph.Resource{Address: "e", Type: graph.TypeVPCGatewayEndpoint, ID: "e", Service: svc}
	}
	for name, c := range map[string]struct {
		rs   []graph.Resource
		want string
		ev   string
	}{
		"all inside":                {[]graph.Resource{bucket("eu-north-1"), subnet("eu-west-1a"), endpoint("com.amazonaws.eu-north-1.s3")}, verdict.Allow, ""},
		"bucket outside":            {[]graph.Resource{bucket("us-east-1")}, verdict.Deny, "outside:b:us-east-1"},
		"subnet outside":            {[]graph.Resource{subnet("us-east-1b")}, verdict.Deny, "outside:s:us-east-1"},
		"endpoint outside":          {[]graph.Resource{endpoint("com.amazonaws.ap-south-1.s3")}, verdict.Deny, "outside:e:ap-south-1"},
		"bucket region not given":   {[]graph.Resource{bucket("")}, verdict.Unknown, "region-unknown:b"},
		"bucket region placeholder": {[]graph.Resource{bucket("${AWS::Region}")}, verdict.Unknown, "region-unknown:b"},
		"subnet without a zone":     {[]graph.Resource{subnet("")}, verdict.Unknown, "region-unknown:s"},
		"outside beats unknown":     {[]graph.Resource{bucket(""), subnet("us-east-1a")}, verdict.Deny, "outside:s:us-east-1"},
		"no regional resource":      {[]graph.Resource{{Address: "r", Type: graph.TypeRouteTable, ID: "r"}}, verdict.Allow, ""},
	} {
		fs := Apply(r, regionGraph(c.rs...), nil)
		if len(fs) != 1 || fs[0].Result != c.want || (c.ev != "" && !reflect.DeepEqual(fs[0].Evidence, []string{c.ev})) {
			t.Errorf("%s: %+v", name, fs)
		}
	}
	// A deleted resource is not part of the plan's state.
	b := bucket("us-east-1")
	b.Change = "delete"
	if fs := Apply(r, regionGraph(b), nil); fs[0].Result != verdict.Allow {
		t.Errorf("deleted: %+v", fs)
	}
}

// ---- ban_cross_account_principal ----

func policyGraph(roleARN, bucketPolicy string) *graph.Graph {
	g := &graph.Graph{Version: 1, Source: graph.Source{Kind: "terraform"}, Resources: []graph.Resource{
		{Address: "aws_s3_bucket.b", Type: graph.TypeS3Bucket, Name: "b", ARN: "arn:aws:s3:::b"},
		{Address: "aws_s3_bucket_policy.b", Type: graph.TypeS3BucketPolicy, Bucket: "b",
			Policy: json.RawMessage(`{"Statement":[` + bucketPolicy + `]}`)},
	}}
	if roleARN != "" {
		g.Resources = append(g.Resources, graph.Resource{Address: "aws_iam_role.r", Type: graph.TypeIAMRole, Name: "r", ARN: roleARN})
	}
	return g
}

func TestBanCrossAccount(t *testing.T) {
	r := []Rule{{ID: "ban", Kind: KindBanCrossAccount}}
	allow := func(principal, extra string) string {
		return `{"Sid":"S","Effect":"Allow","Principal":` + principal + `,"Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"` + extra + `}`
	}
	const in = "arn:aws:iam::1:role/r"
	for name, c := range map[string]struct {
		role, stmt string
		want       string
	}{
		"same account role":        {in, allow(`{"AWS":"arn:aws:iam::1:role/other"}`, ""), verdict.Allow},
		"same account root":        {in, allow(`{"AWS":"arn:aws:iam::1:root"}`, ""), verdict.Allow},
		"bare same account":        {in, allow(`{"AWS":"1234"}`, ""), verdict.Unknown},
		"other account root":       {in, allow(`{"AWS":"arn:aws:iam::2:root"}`, ""), verdict.Deny},
		"other account bare id":    {in, allow(`{"AWS":"222222222222"}`, ""), verdict.Deny},
		"anyone":                   {in, allow(`"*"`, ""), verdict.Deny},
		"anyone in AWS list":       {in, allow(`{"AWS":["arn:aws:iam::1:role/r","*"]}`, ""), verdict.Deny},
		"anyone under a condition": {in, allow(`"*"`, `,"Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-1"}}`), verdict.Unknown},
		"outsider under condition": {in, allow(`{"AWS":"arn:aws:iam::2:root"}`, `,"Condition":{"Bool":{"x":"y"}}`), verdict.Unknown},
		"service principal":        {in, allow(`{"Service":"cloudtrail.amazonaws.com"}`, ""), verdict.Allow},
		"deny statement":           {in, `{"Effect":"Deny","Principal":"*","Action":"s3:*","Resource":"*"}`, verdict.Allow},
		"placeholder principal":    {in, allow(`{"AWS":"arn:aws:iam::${AWS::AccountId}:root"}`, ""), verdict.Unknown},
		"not principal":            {in, `{"Effect":"Allow","NotPrincipal":{"AWS":"x"},"Action":"s3:*","Resource":"*"}`, verdict.Unknown},
		"plan account not known":   {"", allow(`{"AWS":"arn:aws:iam::2:root"}`, ""), verdict.Unknown},
		"anyone needs no account":  {"", allow(`"*"`, ""), verdict.Deny},
		"deny beats unknown":       {in, allow(`{"AWS":["arn:aws:iam::2:root","arn:aws:iam::${AWS::AccountId}:root"]}`, ""), verdict.Deny},
	} {
		fs := Apply(r, policyGraph(c.role, c.stmt), nil)
		if len(fs) != 1 || fs[0].Result != c.want || fs[0].Kind != verdict.KindRule || fs[0].RuleID != "ban" {
			t.Errorf("%s: %+v, want %s", name, fs, c.want)
		}
	}
}

func TestBanCrossAccountBucketPatternAndMalformedPolicy(t *testing.T) {
	g := policyGraph("arn:aws:iam::1:role/r", `{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"*"}`)
	if fs := Apply([]Rule{{ID: "ban", Kind: KindBanCrossAccount, Bucket: "other*"}}, g, nil); len(fs) != 0 {
		t.Fatalf("a rule for another bucket produced %+v", fs)
	}
	g.Resources[1].Policy = json.RawMessage(`{"Statement":[{"Effect":"Bad"}]}`)
	fs := Apply([]Rule{{ID: "ban", Kind: KindBanCrossAccount, Bucket: "b"}}, g, nil)
	if len(fs) != 1 || fs[0].Result != verdict.Unknown {
		t.Fatalf("%+v", fs)
	}
}

// ---- no_public_path ----

func publicGraph(withIGWRoute bool) *graph.Graph {
	g := &graph.Graph{Version: 1, Source: graph.Source{Kind: "terraform"}, Resources: []graph.Resource{
		{Address: "b", Type: graph.TypeS3Bucket, Name: "b", ARN: "arn:aws:s3:::b"},
		{Address: "s", Type: graph.TypeSubnet, ID: "s", RouteTable: "rt"},
		{Address: "rt", Type: graph.TypeRouteTable, ID: "rt"},
	}}
	if withIGWRoute {
		g.Resources = append(g.Resources, graph.Resource{Address: "r", Type: graph.TypeRoute, RouteTable: "rt", Destination: "0.0.0.0/0", TargetKind: graph.TargetInternetGateway, Target: "igw"})
	}
	return g
}

func idf(result string) verdict.Finding {
	return verdict.Finding{ID: "identity:p:s3:GetObject:b", Kind: verdict.KindIdentity, Subject: "p", Action: "s3:GetObject", Resource: "arn:aws:s3:::b", Result: result, Evidence: []string{"x"}}
}

func TestNoPublicPath(t *testing.T) {
	r := []Rule{{ID: "pub", Kind: KindNoPublicPath, Bucket: "b"}}
	for name, c := range map[string]struct {
		igw      bool
		findings []verdict.Finding
		want     string
	}{
		"no subnet routes to an internet gateway": {false, []verdict.Finding{idf(verdict.Allow)}, verdict.Allow},
		"internet route and an allow":             {true, []verdict.Finding{idf(verdict.Allow)}, verdict.Deny},
		"internet route and an unknown":           {true, []verdict.Finding{idf(verdict.Unknown)}, verdict.Unknown},
		"internet route and all denied":           {true, []verdict.Finding{idf(verdict.Deny)}, verdict.Allow},
		"internet route and no findings":          {true, nil, verdict.Allow},
		"allow beats unknown":                     {true, []verdict.Finding{idf(verdict.Unknown), idf(verdict.Allow)}, verdict.Deny},
	} {
		fs := Apply(r, publicGraph(c.igw), c.findings)
		if len(fs) != 1 || fs[0].Result != c.want {
			t.Errorf("%s: %+v, want %s", name, fs, c.want)
		}
	}
	// A finding for another bucket does not count.
	other := idf(verdict.Allow)
	other.Resource = "arn:aws:s3:::other"
	if fs := Apply(r, publicGraph(true), []verdict.Finding{other}); fs[0].Result != verdict.Allow {
		t.Errorf("%+v", fs)
	}
}

// ---- allow_principal_action ----

func TestPrincipalAction(t *testing.T) {
	g := &graph.Graph{Resources: []graph.Resource{{Address: "b", Type: graph.TypeS3Bucket, Name: "b", ARN: "arn:aws:s3:::b"}}}
	r := []Rule{{ID: "who", Kind: KindAllowPrincipalOn, Principal: "arn:aws:iam::1:role/app-*", Action: "s3:GetObject", Bucket: "b"}}
	f := func(subject, action, result string) verdict.Finding {
		return verdict.Finding{ID: "identity:" + subject + ":" + action + ":b", Kind: verdict.KindIdentity, Subject: subject, Action: action, Resource: "arn:aws:s3:::b", Result: result, Evidence: []string{"x"}}
	}
	for name, c := range map[string]struct {
		findings []verdict.Finding
		want     string
	}{
		"only the allowed pattern":        {[]verdict.Finding{f("arn:aws:iam::1:role/app-a", "s3:GetObject", verdict.Allow)}, verdict.Allow},
		"outsider allowed":                {[]verdict.Finding{f("arn:aws:iam::1:role/other", "s3:GetObject", verdict.Allow)}, verdict.Deny},
		"outsider unknown":                {[]verdict.Finding{f("arn:aws:iam::1:role/other", "s3:GetObject", verdict.Unknown)}, verdict.Unknown},
		"outsider denied":                 {[]verdict.Finding{f("arn:aws:iam::1:role/other", "s3:GetObject", verdict.Deny)}, verdict.Allow},
		"outsider allowed another action": {[]verdict.Finding{f("arn:aws:iam::1:role/other", "s3:PutObject", verdict.Allow)}, verdict.Allow},
		"anyone":                          {[]verdict.Finding{f("*", "s3:GetObject", verdict.Allow)}, verdict.Deny},
		"deny beats unknown":              {[]verdict.Finding{f("a", "s3:GetObject", verdict.Unknown), f("b", "s3:GetObject", verdict.Allow)}, verdict.Deny},
		"no findings at all":              {nil, verdict.Allow},
	} {
		fs := Apply(r, g, c.findings)
		if len(fs) != 1 || fs[0].Result != c.want {
			t.Errorf("%s: %+v, want %s", name, fs, c.want)
		}
	}
	// An exact pattern, and an action the engine does not evaluate (cannot be proved).
	exact := []Rule{{ID: "x", Kind: KindAllowPrincipalOn, Principal: "arn:aws:iam::1:role/app", Action: "s3:GetObject", Bucket: "b"}}
	if fs := Apply(exact, g, []verdict.Finding{f("arn:aws:iam::1:role/app-a", "s3:GetObject", verdict.Allow)}); fs[0].Result != verdict.Deny {
		t.Errorf("exact pattern matched a longer name: %+v", fs)
	}
	other := []Rule{{ID: "x", Kind: KindAllowPrincipalOn, Principal: "p", Action: "s3:GetBucketPolicy", Bucket: "b"}}
	if fs := Apply(other, g, nil); fs[0].Result != verdict.Unknown {
		t.Errorf("an action that is not evaluated must not pass: %+v", fs)
	}
}

// ---- unknown fails a rule that required a proof ----

func TestUnknownFailsTheRule(t *testing.T) {
	unknown := verdict.Finding{Kind: verdict.KindRule, Result: verdict.Unknown, RuleID: "r"}
	allow := verdict.Finding{Kind: verdict.KindRule, Result: verdict.Allow, RuleID: "r"}
	deny := verdict.Finding{Kind: verdict.KindRule, Result: verdict.Deny, RuleID: "r"}
	if Passed(unknown) || Passed(deny) || !Passed(allow) {
		t.Fatal("only allow may pass")
	}
	got := Failed([]verdict.Finding{allow, unknown, deny, {Kind: verdict.KindIdentity, Result: verdict.Deny}})
	if len(got) != 2 {
		t.Fatalf("failed = %+v", got)
	}
}

func TestRuleFindingsAreOrderedAndStable(t *testing.T) {
	a := judge(t, tf(t, "failing"), fixtureRules(t))
	b := judge(t, tf(t, "failing"), fixtureRules(t))
	if !reflect.DeepEqual(a, b) {
		t.Fatal("two runs differ")
	}
	s := append([]verdict.Finding{}, a...)
	verdict.Sort(s)
	if !reflect.DeepEqual(a, s) {
		t.Fatal("not in verdict order")
	}
}

func TestGoldenRuleVerdicts(t *testing.T) {
	for _, name := range []string{"passing", "failing"} {
		t.Run(name, func(t *testing.T) {
			g := tf(t, name)
			idfs, _ := identity.Evaluate(g, identity.Options{})
			all := append(idfs, path.EvaluateS3Reach(g)...)
			v := verdict.New(append(all, Apply(fixtureRules(t), g, all)...))
			p := filepath.Join(golden, "rules-"+name+".verdict.json")
			got, _ := json.MarshalIndent(v, "", "  ")
			got = append(got, '\n')
			if *update {
				if err := os.WriteFile(p, got, 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != string(want) {
				t.Fatalf("verdict differs from %s; rerun with -update if intended", p)
			}
		})
	}
}

// ---- v2 actions in the rule file ----

func TestRuleFileCanNameTheV2Actions(t *testing.T) {
	for _, action := range []string{"kms:Decrypt", "kms:Encrypt", "kms:GenerateDataKey", "secretsmanager:GetSecretValue",
		"dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:DeleteItem", "dynamodb:Query", "dynamodb:Scan", "s3:GetObject"} {
		doc := `{"version":1,"rules":[{"id":"x","kind":"allow_principal_action","principal":"arn:aws:iam::1:role/app","action":"` + action + `","resource":"data-*"}]}`
		rs, err := Parse([]byte(doc))
		if err != nil || len(rs) != 1 || rs[0].Resource != "data-*" || rs[0].Action != action {
			t.Errorf("%s: %v %+v", action, err, rs)
		}
	}
	for name, doc := range map[string]string{
		"an action outside the list": `{"version":1,"rules":[{"id":"x","kind":"allow_principal_action","principal":"p","action":"kms:ScheduleKeyDeletion","resource":"k"}]}`,
		"no bucket and no resource":  `{"version":1,"rules":[{"id":"x","kind":"allow_principal_action","principal":"p","action":"kms:Decrypt"}]}`,
		"a mid-pattern wildcard":     `{"version":1,"rules":[{"id":"x","kind":"allow_principal_action","principal":"p","action":"kms:Decrypt","resource":"a*b"}]}`,
		"no new kind":                `{"version":1,"rules":[{"id":"x","kind":"allow_principal_on_key","principal":"p","action":"kms:Decrypt","resource":"k"}]}`,
		"an unknown field":           `{"version":1,"rules":[{"id":"x","kind":"allow_principal_action","principal":"p","action":"kms:Decrypt","resource":"k","key":"k"}]}`,
	} {
		if _, err := Parse([]byte(doc)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestARuleForADataActionJudgesTheMatchingKeySecretOrTable(t *testing.T) {
	v2Rules := func() []Rule {
		rs, err := Load(filepath.Join(fixtures, "rules", "architect-v2.json"))
		if err != nil {
			t.Fatal(err)
		}
		return rs
	}
	v2TF := func(shape string) *graph.Graph {
		g, _, err := loader.LoadTerraformPlan(filepath.Join(fixtures, "v2", shape, "plan.json"))
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	pass := byRule(judge(t, v2TF("passing"), v2Rules()))
	for id, f := range pass {
		if f.Result != verdict.Allow {
			t.Errorf("passing: rule %s = %s (%v)", id, f.Result, f.Evidence)
		}
	}
	for _, id := range []string{"app-decrypts", "app-reads-secret", "app-reads-orders"} {
		if _, ok := pass[id]; !ok {
			t.Errorf("passing: no finding for rule %s", id)
		}
	}
	fail := byRule(judge(t, v2TF("failing"), v2Rules()))
	for _, id := range []string{"app-decrypts", "app-reads-secret", "app-reads-orders", "no-public-data", "no-cross-account", "app-reads"} {
		f := fail[id]
		if f.Result != verdict.Deny || f.RuleID != id {
			t.Errorf("failing: rule %s = %+v", id, f)
		}
	}
	// The key is found by its alias, and the finding names the principal that broke the rule.
	if f := fail["app-decrypts"]; !strings.Contains(strings.Join(f.Evidence, " "), "arn:aws:iam::222222222222:root") || !strings.HasPrefix(f.Resource, "arn:aws:kms:") {
		t.Errorf("%+v", f)
	}
}

func TestAKeyIsMatchedByAliasOrId(t *testing.T) {
	g, _, err := loader.LoadTerraformPlan(filepath.Join(fixtures, "v2", "passing", "plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	app := "arn:aws:iam::111111111111:role/app"
	for _, pattern := range []string{"alias/app-data", "alias/app-*", "1234abcd-12ab-34cd-56ef-1234567890ab", "1234abcd*"} {
		fs := judge(t, g, []Rule{{ID: "k", Kind: KindAllowPrincipalOn, Principal: app, Action: "kms:Decrypt", Resource: pattern}})
		if len(fs) != 1 || fs[0].Result != verdict.Allow {
			t.Errorf("%s: %+v", pattern, fs)
		}
	}
	if fs := judge(t, g, []Rule{{ID: "k", Kind: KindAllowPrincipalOn, Principal: app, Action: "kms:Decrypt", Resource: "alias/other"}}); len(fs) != 0 {
		t.Errorf("a rule naming no resource in the plan produced %+v", fs)
	}
	// A kms rule does not match a bucket or a table of the same name.
	if fs := judge(t, g, []Rule{{ID: "k", Kind: KindAllowPrincipalOn, Principal: app, Action: "kms:Decrypt", Resource: "orders"}}); len(fs) != 0 {
		t.Errorf("%+v", fs)
	}
}

func TestAnS3RuleMayNameTheBucketWithResource(t *testing.T) {
	g := tf(t, "failing")
	rs := []Rule{{ID: "who", Kind: KindAllowPrincipalOn, Principal: "arn:aws:iam::111111111111:role/app", Action: "s3:GetObject", Resource: "sightline-data"}}
	fs := judge(t, g, rs)
	if len(fs) != 1 || fs[0].Result != verdict.Deny {
		t.Fatalf("%+v", fs)
	}
}

func dataGraph(policy string) *graph.Graph {
	doc := func() json.RawMessage {
		if policy == "" {
			return nil
		}
		return json.RawMessage(`{"Statement":[` + policy + `]}`)
	}
	return &graph.Graph{Version: 1, Source: graph.Source{Kind: "terraform"}, Resources: []graph.Resource{
		{Address: "aws_s3_bucket.b", Type: graph.TypeS3Bucket, Name: "b", ARN: "arn:aws:s3:::b"},
		{Address: "aws_iam_role.r", Type: graph.TypeIAMRole, Name: "r", ARN: "arn:aws:iam::1:role/r"},
		{Address: "aws_kms_key.k", Type: graph.TypeKMSKey, ID: "k-1", Name: "alias/app", ARN: "arn:aws:kms:eu-north-1:1:key/k-1", Policy: doc()},
		{Address: "aws_secretsmanager_secret.s", Type: graph.TypeSecret, Name: "app/db", ARN: "arn:aws:secretsmanager:eu-north-1:1:secret:app/db-AbCdEf", Policy: doc()},
		{Address: "aws_dynamodb_table.t", Type: graph.TypeDynamoDBTable, Name: "orders", ARN: "arn:aws:dynamodb:eu-north-1:1:table/orders", Policy: doc()},
	}}
}

func TestBanCrossAccountJudgesTheKeySecretAndTablePoliciesWhenARuleNamesThem(t *testing.T) {
	allow := func(principal, extra string) string {
		return `{"Sid":"S","Effect":"Allow","Principal":` + principal + `,"Action":"*","Resource":"*"` + extra + `}`
	}
	other := `{"AWS":"arn:aws:iam::2:root"}`
	for name, c := range map[string]struct {
		stmt string
		want string
	}{
		"no policy":                         {"", verdict.Allow},
		"same account":                      {allow(`{"AWS":"arn:aws:iam::1:root"}`, ""), verdict.Allow},
		"another account":                   {allow(other, ""), verdict.Deny},
		"anyone":                            {allow(`"*"`, ""), verdict.Deny},
		"deny statement":                    {`{"Effect":"Deny","Principal":"*","Action":"*","Resource":"*"}`, verdict.Allow},
		"outsider under an unknown key":     {allow(other, `,"Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-1"}}`), verdict.Unknown},
		"outsider under a false condition":  {allow(other, `,"Condition":{"StringEquals":{"aws:PrincipalAccount":"3"}}`), verdict.Allow},
		"outsider under a true condition":   {allow(other, `,"Condition":{"StringEquals":{"aws:PrincipalAccount":"2"}}`), verdict.Deny},
		"anyone under an account condition": {allow(`"*"`, `,"Condition":{"StringEquals":{"aws:PrincipalAccount":"1"}}`), verdict.Unknown},
	} {
		fs := Apply([]Rule{{ID: "ban", Kind: KindBanCrossAccount, Resource: "*"}}, dataGraph(c.stmt), nil)
		got := map[string]string{}
		for _, f := range fs {
			got[f.Subject] = f.Result
		}
		if len(fs) != 3 || got["key-policy"] != c.want || got["secret-policy"] != c.want || got["table-policy"] != c.want {
			t.Errorf("%s: %+v, want %s for a key, a secret, and a table", name, fs, c.want)
		}
	}
	// A key matches by its alias, and the finding names the resource.
	fs := Apply([]Rule{{ID: "ban", Kind: KindBanCrossAccount, Resource: "alias/app"}}, dataGraph(allow(other, "")), nil)
	if len(fs) != 1 || fs[0].Resource != "arn:aws:kms:eu-north-1:1:key/k-1" || fs[0].Result != verdict.Deny {
		t.Fatalf("%+v", fs)
	}
	// A rule that names no resource keeps today's findings: buckets only.
	fs = Apply([]Rule{{ID: "ban", Kind: KindBanCrossAccount}}, dataGraph(allow(other, "")), nil)
	if len(fs) != 1 || fs[0].Subject != "bucket-policy" {
		t.Fatalf("%+v", fs)
	}
}

func TestARuleFileMayNameAResourceOnBanCrossAccountPrincipal(t *testing.T) {
	rs, err := Parse([]byte(`{"version":1,"rules":[{"id":"no-outsiders","kind":"ban_cross_account_principal","resource":"alias/app-*"}]}`))
	if err != nil || len(rs) != 1 || rs[0].Resource != "alias/app-*" {
		t.Fatalf("%+v %v", rs, err)
	}
}

// ---- require_path ----

func pathFinding(subject, service, result string) verdict.Finding {
	return verdict.Finding{ID: "path:" + subject + ":reach-" + service + ":" + service, Kind: verdict.KindPath, Subject: subject,
		Action: "reach-" + service, Resource: service, Result: result, Evidence: []string{"subnet:" + subject}}
}

func TestRequirePathPassesOnlyWhenEveryMatchingSubnetIsProvedReachable(t *testing.T) {
	findings := []verdict.Finding{
		pathFinding("aws_subnet.a", "kms", verdict.Reachable),
		pathFinding("aws_subnet.b", "kms", verdict.Unreachable),
		pathFinding("aws_subnet.c", "kms", verdict.Unknown),
		pathFinding("aws_subnet.d", "dynamodb", verdict.Reachable),
		pathFinding("other.e", "kms", verdict.Unreachable),
	}
	rs := []Rule{{ID: "kms", Kind: KindRequirePath, Service: "kms", Subnet: "aws_subnet.*"}}
	got := map[string]string{}
	for _, f := range Apply(rs, &graph.Graph{}, findings) {
		got[f.Subject] = f.Result
		if f.Kind != verdict.KindRule || f.RuleID != "kms" || f.Action != KindRequirePath || !strings.HasPrefix(f.Resource, "path:") {
			t.Errorf("%+v", f)
		}
	}
	want := map[string]string{"aws_subnet.a": verdict.Allow, "aws_subnet.b": verdict.Deny, "aws_subnet.c": verdict.Unknown}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if failed := Failed(Apply(rs, &graph.Graph{}, findings)); len(failed) != 2 {
		t.Fatalf("an unreachable or unknown path must fail: %+v", failed)
	}
	// A pattern that matches no subnet cannot be proved: it is unknown, and unknown fails.
	fs := Apply([]Rule{{ID: "none", Kind: KindRequirePath, Service: "kms", Subnet: "nothing"}}, &graph.Graph{}, findings)
	if len(fs) != 1 || fs[0].Result != verdict.Unknown || len(Failed(fs)) != 1 {
		t.Fatalf("%+v", fs)
	}
	// An unknown path is never turned into a pass, whatever the service.
	if fs := Apply([]Rule{{ID: "d", Kind: KindRequirePath, Service: "dynamodb", Subnet: "aws_subnet.d"}}, &graph.Graph{}, findings); len(fs) != 1 || fs[0].Result != verdict.Allow {
		t.Fatalf("%+v", fs)
	}
}

func TestARuleFileMayRequireAPath(t *testing.T) {
	rs, err := Parse([]byte(`{"version":1,"rules":[{"id":"p","kind":"require_path","service":"secretsmanager","subnet":"aws_subnet.private*"}]}`))
	if err != nil || len(rs) != 1 || rs[0].Service != "secretsmanager" || rs[0].Subnet != "aws_subnet.private*" {
		t.Fatalf("%+v %v", rs, err)
	}
	for name, doc := range map[string]string{
		"no service":      `{"version":1,"rules":[{"id":"p","kind":"require_path","subnet":"a"}]}`,
		"no subnet":       `{"version":1,"rules":[{"id":"p","kind":"require_path","service":"kms"}]}`,
		"unknown service": `{"version":1,"rules":[{"id":"p","kind":"require_path","service":"rds","subnet":"a"}]}`,
	} {
		if _, err := Parse([]byte(doc)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestNoPublicPathCanNameAKeyASecretOrATable(t *testing.T) {
	const key = "arn:aws:kms:eu-north-1:1:key/k-1"
	internet := func(g *graph.Graph) *graph.Graph {
		g.Resources = append(g.Resources,
			graph.Resource{Address: "aws_subnet.pub", Type: graph.TypeSubnet, ID: "s-pub", RouteTable: "rt"},
			graph.Resource{Address: "aws_route_table.pub", Type: graph.TypeRouteTable, ID: "rt"},
			graph.Resource{Address: "aws_route.igw", Type: graph.TypeRoute, RouteTable: "rt", Destination: "0.0.0.0/0", TargetKind: graph.TargetInternetGateway, Target: "igw-1"})
		return g
	}
	idf := func(result string) []verdict.Finding {
		return []verdict.Finding{{ID: "identity:r:kms:Decrypt:k-1", Kind: verdict.KindIdentity, Subject: "r", Action: "kms:Decrypt", Resource: key, Result: result, Evidence: []string{"x"}}}
	}
	rs := []Rule{{ID: "np", Kind: KindNoPublicPath, Resource: "alias/app"}}
	for name, c := range map[string]struct {
		g    *graph.Graph
		in   []verdict.Finding
		want string
	}{
		"an internet route and an allowed principal": {internet(dataGraph("")), idf(verdict.Allow), verdict.Deny},
		"an internet route and an undecided one":     {internet(dataGraph("")), idf(verdict.Unknown), verdict.Unknown},
		"an internet route and no principal allowed": {internet(dataGraph("")), idf(verdict.Deny), verdict.Allow},
		"no internet route":                          {dataGraph(""), idf(verdict.Allow), verdict.Allow},
	} {
		fs := Apply(rs, c.g, c.in)
		if len(fs) != 1 || fs[0].Result != c.want || fs[0].Resource != key {
			t.Errorf("%s: %+v, want %s", name, fs, c.want)
		}
	}
	// The bucket form is unchanged.
	fs := Apply([]Rule{{ID: "np", Kind: KindNoPublicPath, Bucket: "b"}}, dataGraph(""), nil)
	if len(fs) != 1 || fs[0].Resource != "arn:aws:s3:::b" {
		t.Fatalf("%+v", fs)
	}
	if _, err := Parse([]byte(`{"version":1,"rules":[{"id":"np","kind":"no_public_path"}]}`)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a rule that names nothing must be invalid: %v", err)
	}
	if rs, err := Parse([]byte(`{"version":1,"rules":[{"id":"np","kind":"no_public_path","resource":"alias/app"}]}`)); err != nil || rs[0].Resource != "alias/app" {
		t.Fatalf("%+v %v", rs, err)
	}
}

func TestAllowedRegionsChecksV2DataPlaneResources(t *testing.T) {
	rs := []Rule{{ID: "eu", Kind: KindAllowedRegions, Regions: []string{"eu-north-1"}}}
	for name, res := range map[string]graph.Resource{
		"kms outside":      {Address: "aws_kms_key.k", Type: graph.TypeKMSKey, ID: "k", Region: "us-east-1"},
		"secret outside":   {Address: "aws_secretsmanager_secret.s", Type: graph.TypeSecret, Name: "s", Region: "us-west-2"},
		"dynamodb outside": {Address: "aws_dynamodb_table.t", Type: graph.TypeDynamoDBTable, Name: "t", Region: "ap-south-1"},
	} {
		fs := Apply(rs, regionGraph(res), nil)
		if len(fs) != 1 || fs[0].Result != verdict.Deny {
			t.Errorf("%s: got %+v, want deny", name, fs)
		}
	}
	for name, res := range map[string]graph.Resource{
		"kms unknown":      {Address: "aws_kms_key.k", Type: graph.TypeKMSKey, ID: "k"},
		"secret unknown":   {Address: "aws_secretsmanager_secret.s", Type: graph.TypeSecret, Name: "s", Region: "${AWS::Region}"},
		"dynamodb unknown": {Address: "aws_dynamodb_table.t", Type: graph.TypeDynamoDBTable, Name: "t"},
	} {
		fs := Apply(rs, regionGraph(res), nil)
		if len(fs) != 1 || fs[0].Result != verdict.Unknown {
			t.Errorf("%s: got %+v, want unknown", name, fs)
		}
	}
	okGraph := regionGraph(
		graph.Resource{Address: "aws_kms_key.k", Type: graph.TypeKMSKey, ID: "k", Region: "eu-north-1"},
		graph.Resource{Address: "aws_secretsmanager_secret.s", Type: graph.TypeSecret, Name: "s", Region: "eu-north-1"},
		graph.Resource{Address: "aws_dynamodb_table.t", Type: graph.TypeDynamoDBTable, Name: "t", Region: "eu-north-1"},
	)
	if fs := Apply(rs, okGraph, nil); len(fs) != 1 || fs[0].Result != verdict.Allow {
		t.Fatalf("all v2 in allowed region: %+v", fs)
	}
}

func TestBanCrossAccountChecksRoleTrustPoliciesAndUnreadableResourcePolicies(t *testing.T) {
	// Rule schema accepts optional role field on ban_cross_account_principal.
	parsed, err := Parse([]byte(`{"version":1,"rules":[{"id":"trust","kind":"ban_cross_account_principal","role":"app*"}]}`))
	if err != nil || len(parsed) != 1 || parsed[0].Role != "app*" {
		t.Fatalf("parse role rule: %+v %v", parsed, err)
	}
	g := &graph.Graph{Version: 1, Resources: []graph.Resource{
		{
			Address: "aws_iam_role.app_good", Type: graph.TypeIAMRole, Name: "app-good", ARN: "arn:aws:iam::111111111111:role/app-good",
			AssumeRolePolicy: json.RawMessage(`{"Statement":[{"Sid":"EC2","Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}`),
		},
		{
			Address: "aws_iam_role.app_bad", Type: graph.TypeIAMRole, Name: "app-bad", ARN: "arn:aws:iam::111111111111:role/app-bad",
			AssumeRolePolicy: json.RawMessage(`{"Statement":[{"Sid":"Ext","Effect":"Allow","Principal":{"AWS":"arn:aws:iam::222222222222:root"},"Action":"sts:AssumeRole"}]}`),
		},
		{
			Address: "aws_kms_key.bad", Type: graph.TypeKMSKey, ID: "k1", Name: "alias/k1", ARN: "arn:aws:kms:eu-north-1:111111111111:key/k1",
			Policy: json.RawMessage(`{"Statement":[{"Effect":"Invalid","Action":"*"}]}`),
		},
	}}
	fs := Apply(parsed, g, nil)
	if len(fs) != 2 {
		t.Fatalf("role trust findings = %+v", fs)
	}
	byRes := map[string]verdict.Finding{}
	for _, f := range fs {
		byRes[f.Resource] = f
	}
	if byRes["arn:aws:iam::111111111111:role/app-good"].Result != verdict.Allow {
		t.Fatalf("good role = %+v", byRes["arn:aws:iam::111111111111:role/app-good"])
	}
	if byRes["arn:aws:iam::111111111111:role/app-bad"].Result != verdict.Deny {
		t.Fatalf("bad role = %+v", byRes["arn:aws:iam::111111111111:role/app-bad"])
	}

	// Malformed v2 resource policy surfaces as unknown rather than silently passing.
	rfs := Apply([]Rule{{ID: "k", Kind: KindBanCrossAccount, Resource: "alias/k1"}}, g, nil)
	if len(rfs) != 1 || rfs[0].Result != verdict.Unknown {
		t.Fatalf("unreadable key policy = %+v, want unknown", rfs)
	}
}
