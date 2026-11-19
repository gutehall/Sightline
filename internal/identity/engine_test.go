package identity

import (
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/gutehall/Sightline/internal/graph"
	"github.com/gutehall/Sightline/internal/loader"
	"github.com/gutehall/Sightline/internal/verdict"
)

var update = flag.Bool("update", false, "rewrite golden verdicts")

const (
	fixtures = "../../test/fixtures"
	golden   = "../../test/golden"
)

const (
	appARN  = "arn:aws:iam::111111111111:role/app"
	other   = "arn:aws:iam::222222222222:root"
	roleARN = "arn:aws:iam::1:role/r"
)

func tf(t *testing.T, name string) *graph.Graph {
	t.Helper()
	g, _, err := loader.LoadTerraformPlan(filepath.Join(fixtures, name, "plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func eval(t *testing.T, g *graph.Graph) []verdict.Finding {
	t.Helper()
	fs, err := Evaluate(g, Options{})
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

func find(t *testing.T, fs []verdict.Finding, subject, action string) verdict.Finding {
	t.Helper()
	for _, f := range fs {
		if f.Subject == subject && f.Action == action {
			return f
		}
	}
	t.Fatalf("no finding for %s %s in %+v", subject, action, fs)
	return verdict.Finding{}
}

func TestPassingFixtureAllowsGetObjectForTheAppRole(t *testing.T) {
	fs := eval(t, tf(t, "passing"))
	f := find(t, fs, appARN, "s3:GetObject")
	if f.Result != verdict.Allow || !reflect.DeepEqual(f.Evidence, []string{"identity:ReadData", "bucket:AllowApp", "scp:not-applied", "session:not-applied", "rcp:not-applied"}) {
		t.Fatalf("%+v", f)
	}
	for _, a := range []string{"s3:PutObject", "s3:DeleteObject", "s3:ListBucket"} {
		if f := find(t, fs, appARN, a); f.Result != verdict.Deny || !reflect.DeepEqual(f.Evidence, []string{"identity:implicit-deny", "scp:not-applied", "session:not-applied", "rcp:not-applied"}) {
			t.Fatalf("%s: %+v", a, f)
		}
	}
	// One role, and the bucket policy names no one else: 4 actions.
	if len(fs) != 4 {
		t.Fatalf("findings = %d, want 4", len(fs))
	}
}

func TestFailingFixtureAllowsGetObjectForTheOtherAccount(t *testing.T) {
	fs := eval(t, tf(t, "failing"))
	f := find(t, fs, other, "s3:GetObject")
	if f.Result != verdict.Allow || !reflect.DeepEqual(f.Evidence, []string{"bucket:AllowOtherAccount", "rcp:not-applied"}) {
		t.Fatalf("%+v", f)
	}
	if f := find(t, fs, other, "s3:PutObject"); f.Result != verdict.Deny {
		t.Fatalf("%+v", f)
	}
	if f := find(t, fs, appARN, "s3:GetObject"); f.Result != verdict.Allow || !reflect.DeepEqual(f.Evidence, []string{"identity:ReadData", "scp:not-applied", "session:not-applied", "rcp:not-applied"}) {
		t.Fatalf("%+v", f)
	}
}

func TestChangeSetAndCDKGiveTheSameResults(t *testing.T) {
	base := eval(t, tf(t, "passing"))
	opts := loader.CFNOptions{AccountID: "111111111111", Region: "eu-north-1"}
	cfn, _, err := loader.LoadCloudFormationChangeSet(
		filepath.Join(fixtures, "cloudformation/passing/changeset.json"),
		filepath.Join(fixtures, "cloudformation/passing/template.json"), opts)
	if err != nil {
		t.Fatal(err)
	}
	cdk, _, err := loader.LoadCDKSynth(filepath.Join(fixtures, "cdk/passing"), loader.CFNOptions{})
	if err != nil {
		t.Fatal(err)
	}
	summary := func(fs []verdict.Finding) []string {
		var out []string
		for _, f := range fs {
			out = append(out, f.Subject+" "+f.Action+" "+f.Result)
		}
		return out
	}
	for name, g := range map[string]*graph.Graph{"change set": cfn, "cdk": cdk} {
		if got, want := summary(eval(t, g)), summary(base); !reflect.DeepEqual(got, want) {
			t.Fatalf("%s:\n got %v\nwant %v", name, got, want)
		}
	}
}

// --- synthetic graphs ---

func doc(statements string) json.RawMessage {
	return json.RawMessage(`{"Version":"2012-10-17","Statement":[` + statements + `]}`)
}

func world(identity, bucket string) *graph.Graph {
	g := &graph.Graph{Version: 1, Source: graph.Source{Kind: "terraform"}, Resources: []graph.Resource{
		{Address: "aws_s3_bucket.b", Type: graph.TypeS3Bucket, Name: "b", ARN: "arn:aws:s3:::b"},
		{Address: "aws_iam_role.r", Type: graph.TypeIAMRole, Name: "r", ARN: roleARN},
	}}
	if identity != "" {
		g.Resources = append(g.Resources, graph.Resource{Address: "aws_iam_role_policy.r", Type: graph.TypeIAMPolicy, Role: "r", Policy: doc(identity)})
	}
	if bucket != "" {
		g.Resources = append(g.Resources, graph.Resource{Address: "aws_s3_bucket_policy.b", Type: graph.TypeS3BucketPolicy, Bucket: "b", Policy: doc(bucket)})
	}
	return g
}

func result(t *testing.T, g *graph.Graph, action string) verdict.Finding {
	t.Helper()
	return find(t, eval(t, g), roleARN, action)
}

func TestExplicitDenyInEitherPolicyDenies(t *testing.T) {
	allow := `{"Sid":"A","Effect":"Allow","Action":"s3:*","Resource":["arn:aws:s3:::b","arn:aws:s3:::b/*"]}`
	idDeny := `{"Sid":"IdDeny","Effect":"Deny","Action":"s3:DeleteObject","Resource":"arn:aws:s3:::b/*"}`
	bDeny := `{"Sid":"BucketDeny","Effect":"Deny","Principal":"*","Action":"s3:PutObject","Resource":"arn:aws:s3:::b/*"}`

	g := world(allow+","+idDeny, bDeny)
	if f := result(t, g, "s3:DeleteObject"); f.Result != verdict.Deny || !reflect.DeepEqual(f.Evidence, []string{"identity:IdDeny", "scp:not-applied", "session:not-applied", "rcp:not-applied"}) {
		t.Fatalf("identity deny: %+v", f)
	}
	if f := result(t, g, "s3:PutObject"); f.Result != verdict.Deny || !reflect.DeepEqual(f.Evidence, []string{"bucket:BucketDeny", "scp:not-applied", "session:not-applied", "rcp:not-applied"}) {
		t.Fatalf("bucket deny: %+v", f)
	}
	if f := result(t, g, "s3:GetObject"); f.Result != verdict.Allow {
		t.Fatalf("get: %+v", f)
	}
}

func TestMissingIdentityAllowDeniesWithAccountRootButAllowsWithDirectSameAccountBucketGrant(t *testing.T) {
	// Account-root delegation in a bucket policy still requires an identity Allow.
	gRoot := world("", `{"Sid":"Root","Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111111111111:root"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}`)
	if f := result(t, gRoot, "s3:GetObject"); f.Result != verdict.Deny || !reflect.DeepEqual(f.Evidence, []string{"identity:implicit-deny", "scp:not-applied", "session:not-applied", "rcp:not-applied"}) {
		t.Fatalf("root delegation: %+v", f)
	}
	// A direct same-account role grant in a bucket policy allows without an identity Allow (decision 0009).
	gDirect := world("", `{"Sid":"B","Effect":"Allow","Principal":{"AWS":"`+roleARN+`"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}`)
	gDirect.Resources[0].AccountID = "1"
	if f := result(t, gDirect, "s3:GetObject"); f.Result != verdict.Allow || !reflect.DeepEqual(f.Evidence, []string{"bucket:B", "scp:not-applied", "session:not-applied", "rcp:not-applied"}) {
		t.Fatalf("direct grant: %+v", f)
	}
}

func TestEvidenceUsesPolicyAddressWhenThereIsNoSid(t *testing.T) {
	g := world(`{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}`, "")
	if f := result(t, g, "s3:GetObject"); f.Result != verdict.Allow || !reflect.DeepEqual(f.Evidence, []string{"identity:aws_iam_role_policy.r", "scp:not-applied", "session:not-applied", "rcp:not-applied"}) {
		t.Fatalf("%+v", f)
	}
}

func TestWildcardsAndNotAction(t *testing.T) {
	g := world(`{"Sid":"W","Effect":"Allow","Action":"s3:Get*","Resource":"*"},
	            {"Sid":"N","Effect":"Allow","NotAction":["s3:Put*","s3:Get*","s3:List*"],"Resource":"arn:aws:s3:::b/*"}`, "")
	for action, want := range map[string]string{
		"s3:GetObject": verdict.Allow, "s3:DeleteObject": verdict.Allow,
		"s3:PutObject": verdict.Deny, "s3:ListBucket": verdict.Deny,
	} {
		if f := result(t, g, action); f.Result != want {
			t.Fatalf("%s: %+v, want %s", action, f, want)
		}
	}
}

func TestPartialResourceAndConditionsAreUnknown(t *testing.T) {
	t.Run("allow scoped to a prefix", func(t *testing.T) {
		g := world(`{"Sid":"P","Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/reports/*"}`, "")
		if f := result(t, g, "s3:GetObject"); f.Result != verdict.Unknown || !reflect.DeepEqual(f.Evidence, []string{"identity:P", "scp:not-applied", "session:not-applied", "rcp:not-applied"}) {
			t.Fatalf("%+v", f)
		}
	})
	t.Run("deny scoped to a prefix", func(t *testing.T) {
		g := world(`{"Sid":"A","Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"},
		            {"Sid":"D","Effect":"Deny","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/secret/*"}`, "")
		if f := result(t, g, "s3:GetObject"); f.Result != verdict.Unknown || !reflect.DeepEqual(f.Evidence, []string{"identity:D", "scp:not-applied", "session:not-applied", "rcp:not-applied"}) {
			t.Fatalf("%+v", f)
		}
	})
	t.Run("disjoint prefix deny does not matter", func(t *testing.T) {
		g := world(`{"Sid":"A","Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"},
		            {"Sid":"D","Effect":"Deny","Action":"s3:GetObject","Resource":"arn:aws:s3:::other/*"}`, "")
		if f := result(t, g, "s3:GetObject"); f.Result != verdict.Allow {
			t.Fatalf("%+v", f)
		}
	})
	t.Run("conditional allow", func(t *testing.T) {
		g := world(`{"Sid":"C","Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*","Condition":{"Bool":{"aws:SecureTransport":"true"}}}`, "")
		if f := result(t, g, "s3:GetObject"); f.Result != verdict.Unknown {
			t.Fatalf("%+v", f)
		}
	})
	t.Run("conditional deny", func(t *testing.T) {
		g := world(`{"Sid":"A","Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}`,
			`{"Sid":"D","Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*","Condition":{"StringNotEquals":{"aws:SourceVpce":"vpce-1"}}}`)
		if f := result(t, g, "s3:GetObject"); f.Result != verdict.Unknown || !reflect.DeepEqual(f.Evidence, []string{"bucket:D", "scp:not-applied", "session:not-applied", "rcp:not-applied"}) {
			t.Fatalf("%+v", f)
		}
	})
	t.Run("unresolved value", func(t *testing.T) {
		g := world(`{"Sid":"U","Effect":"Allow","Action":"s3:GetObject","Resource":"${unresolved:Fn::If}"}`, "")
		if f := result(t, g, "s3:GetObject"); f.Result != verdict.Unknown {
			t.Fatalf("%+v", f)
		}
	})
}

func TestUnresolvedManagedPolicyAttachmentIsUnknownNotDeny(t *testing.T) {
	g := world("", "")
	g.Resources = append(g.Resources, graph.Resource{Address: "att", Type: graph.TypeIAMPolicyAttach, Role: "r", PolicyARN: "arn:aws:iam::aws:policy/AmazonS3FullAccess"})
	if f := result(t, g, "s3:GetObject"); f.Result != verdict.Unknown || !reflect.DeepEqual(f.Evidence, []string{"identity:attachment:arn:aws:iam::aws:policy/AmazonS3FullAccess", "scp:not-applied", "session:not-applied", "rcp:not-applied"}) {
		t.Fatalf("%+v", f)
	}
}

func TestManagedPolicyInTheGraphIsApplied(t *testing.T) {
	g := world("", "")
	g.Resources = append(g.Resources,
		graph.Resource{Address: "aws_iam_policy.p", Type: graph.TypeIAMPolicy, Name: "p", ARN: "arn:aws:iam::1:policy/p",
			Policy: doc(`{"Sid":"M","Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}`)},
		graph.Resource{Address: "att", Type: graph.TypeIAMPolicyAttach, Role: "r", PolicyARN: "arn:aws:iam::1:policy/p"})
	if f := result(t, g, "s3:GetObject"); f.Result != verdict.Allow || !reflect.DeepEqual(f.Evidence, []string{"identity:M", "scp:not-applied", "session:not-applied", "rcp:not-applied"}) {
		t.Fatalf("%+v", f)
	}
}

func TestPublicBucketPolicyYieldsAnAnyoneFinding(t *testing.T) {
	g := world("", `{"Sid":"Public","Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}`)
	f := find(t, eval(t, g), "*", "s3:GetObject")
	if f.Result != verdict.Allow || !reflect.DeepEqual(f.Evidence, []string{"bucket:Public", "rcp:not-applied"}) {
		t.Fatalf("%+v", f)
	}
	// Everyone includes the same-account role: a public bucket policy allows it directly (decision 0009).
	g.Resources[0].AccountID = "1"
	if f := result(t, g, "s3:GetObject"); f.Result != verdict.Allow || !reflect.DeepEqual(f.Evidence, []string{"bucket:Public", "scp:not-applied", "session:not-applied", "rcp:not-applied"}) {
		t.Fatalf("%+v", f)
	}
}

func TestDeletedResourcesAreNotPartOfTheState(t *testing.T) {
	g := world(`{"Sid":"A","Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}`, "")
	g.Resources[2].Change = "delete" // the identity policy
	if f := result(t, g, "s3:GetObject"); f.Result != verdict.Deny {
		t.Fatalf("%+v", f)
	}
}

func TestAccountRootInBucketPolicyCoversRolesOfThatAccount(t *testing.T) {
	g := world(`{"Sid":"A","Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}`,
		`{"Sid":"D","Effect":"Deny","Principal":{"AWS":"arn:aws:iam::1:root"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}`)
	if f := result(t, g, "s3:GetObject"); f.Result != verdict.Deny || !reflect.DeepEqual(f.Evidence, []string{"bucket:D", "scp:not-applied", "session:not-applied", "rcp:not-applied"}) {
		t.Fatalf("%+v", f)
	}
}

func TestMalformedPolicyIsAnError(t *testing.T) {
	g := world("", "")
	g.Resources = append(g.Resources, graph.Resource{Address: "bad", Type: graph.TypeS3BucketPolicy, Bucket: "b", Policy: json.RawMessage(`{"Statement":[{"Effect":"Maybe","Action":"s3:*"}]}`)})
	if _, err := Evaluate(g, Options{}); err == nil || !strings.Contains(err.Error(), "bad") {
		t.Fatalf("err = %v", err)
	}
}

func TestFindingsAreOrderedAndStable(t *testing.T) {
	fs := eval(t, tf(t, "failing"))
	if !reflect.DeepEqual(fs, eval(t, tf(t, "failing"))) {
		t.Fatal("two runs differ")
	}
	sorted := append([]verdict.Finding{}, fs...)
	verdict.Sort(sorted)
	if !reflect.DeepEqual(fs, sorted) {
		t.Fatal("findings are not in kind, subject, resource, action order")
	}
}

func TestGoldenVerdicts(t *testing.T) {
	for _, name := range []string{"passing", "failing"} {
		t.Run(name, func(t *testing.T) {
			v := verdict.New(eval(t, tf(t, name)))
			path := filepath.Join(golden, "identity-"+name+".verdict.json")
			got, _ := json.MarshalIndent(v, "", "  ")
			got = append(got, '\n')
			if *update {
				if err := os.WriteFile(path, got, 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != string(want) {
				t.Fatalf("verdict differs from %s; rerun with -update if intended", path)
			}
		})
	}
}

// --- boundary and SCP ---

const allowGet = `{"Sid":"A","Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}`

func withBoundary(g *graph.Graph, boundaryARN, boundaryStatements string) *graph.Graph {
	g.Resources[1].PermissionsBoundary = boundaryARN
	if boundaryStatements != "" {
		g.Resources = append(g.Resources, graph.Resource{Address: "aws_iam_policy.bd", Type: graph.TypeIAMPolicy, Name: "bd", ARN: boundaryARN, Policy: doc(boundaryStatements)})
	}
	return g
}

func TestBoundaryMustAlsoAllow(t *testing.T) {
	const arn = "arn:aws:iam::1:policy/bd"
	t.Run("boundary allows", func(t *testing.T) {
		g := withBoundary(world(allowGet, ""), arn, `{"Sid":"BA","Effect":"Allow","Action":"s3:*","Resource":"*"}`)
		if f := result(t, g, "s3:GetObject"); f.Result != verdict.Allow || !reflect.DeepEqual(f.Evidence, []string{"identity:A", "boundary:BA", "scp:not-applied", "session:not-applied", "rcp:not-applied"}) {
			t.Fatalf("%+v", f)
		}
	})
	t.Run("boundary does not allow", func(t *testing.T) {
		g := withBoundary(world(allowGet, ""), arn, `{"Sid":"BP","Effect":"Allow","Action":"s3:PutObject","Resource":"*"}`)
		if f := result(t, g, "s3:GetObject"); f.Result != verdict.Deny || !reflect.DeepEqual(f.Evidence, []string{"boundary:implicit-deny", "scp:not-applied", "session:not-applied", "rcp:not-applied"}) {
			t.Fatalf("%+v", f)
		}
	})
	t.Run("boundary denies", func(t *testing.T) {
		g := withBoundary(world(allowGet, ""), arn, `{"Sid":"BA","Effect":"Allow","Action":"s3:*","Resource":"*"},{"Sid":"BD","Effect":"Deny","Action":"s3:GetObject","Resource":"*"}`)
		if f := result(t, g, "s3:GetObject"); f.Result != verdict.Deny || !reflect.DeepEqual(f.Evidence, []string{"boundary:BD", "scp:not-applied", "session:not-applied", "rcp:not-applied"}) {
			t.Fatalf("%+v", f)
		}
	})
	t.Run("boundary not in the plan", func(t *testing.T) {
		g := withBoundary(world(allowGet, ""), arn, "")
		if f := result(t, g, "s3:GetObject"); f.Result != verdict.Unknown || !reflect.DeepEqual(f.Evidence, []string{"boundary:unresolved:" + arn, "scp:not-applied", "session:not-applied", "rcp:not-applied"}) {
			t.Fatalf("%+v", f)
		}
	})
	t.Run("both layers lack an allow", func(t *testing.T) {
		g := withBoundary(world("", ""), arn, `{"Sid":"BP","Effect":"Allow","Action":"s3:PutObject","Resource":"*"}`)
		if f := result(t, g, "s3:GetObject"); f.Result != verdict.Deny || !reflect.DeepEqual(f.Evidence, []string{"identity:implicit-deny", "boundary:implicit-deny", "scp:not-applied", "session:not-applied", "rcp:not-applied"}) {
			t.Fatalf("%+v", f)
		}
	})
}

func withSCP(g *graph.Graph, statements string) *graph.Graph {
	g.SCP = doc(statements)
	return g
}

func TestSCPDenyDeniesAndNamesTheLayer(t *testing.T) {
	g := withSCP(world(allowGet, ""), `{"Sid":"NoGet","Effect":"Deny","Action":"s3:GetObject","Resource":"*"}`)
	f := result(t, g, "s3:GetObject")
	if f.Result != verdict.Deny || !reflect.DeepEqual(f.Evidence, []string{"scp:NoGet", "session:not-applied", "rcp:not-applied"}) {
		t.Fatalf("%+v", f)
	}
}

func TestSCPAppliedMeansNoNotAppliedMarker(t *testing.T) {
	g := withSCP(world(allowGet, ""), `{"Sid":"NoDeleteBucket","Effect":"Deny","Action":"s3:DeleteBucket","Resource":"*"}`)
	if f := result(t, g, "s3:GetObject"); f.Result != verdict.Allow || !reflect.DeepEqual(f.Evidence, []string{"identity:A", "session:not-applied", "rcp:not-applied"}) {
		t.Fatalf("%+v", f)
	}
}

func TestSCPAllowListMustAllow(t *testing.T) {
	g := withSCP(world(allowGet, ""), `{"Sid":"OnlyPut","Effect":"Allow","Action":"s3:PutObject","Resource":"*"}`)
	if f := result(t, g, "s3:GetObject"); f.Result != verdict.Deny || !reflect.DeepEqual(f.Evidence, []string{"scp:implicit-deny", "session:not-applied", "rcp:not-applied"}) {
		t.Fatalf("%+v", f)
	}
	g = withSCP(world(allowGet, ""), `{"Sid":"AllS3","Effect":"Allow","Action":"s3:*","Resource":"*"}`)
	if f := result(t, g, "s3:GetObject"); f.Result != verdict.Allow || !reflect.DeepEqual(f.Evidence, []string{"identity:A", "scp:AllS3", "session:not-applied", "rcp:not-applied"}) {
		t.Fatalf("%+v", f)
	}
}

func TestConditionalSCPDenyIsUnknown(t *testing.T) {
	g := withSCP(world(allowGet, ""), `{"Sid":"Region","Effect":"Deny","Action":"*","Resource":"*","Condition":{"StringNotEquals":{"aws:RequestedRegion":"eu-north-1"}}}`)
	if f := result(t, g, "s3:GetObject"); f.Result != verdict.Unknown || !reflect.DeepEqual(f.Evidence, []string{"scp:Region", "session:not-applied", "rcp:not-applied"}) {
		t.Fatalf("%+v", f)
	}
}

func TestSCPDoesNotApplyToExternalPrincipals(t *testing.T) {
	g := withSCP(world("", `{"Sid":"X","Effect":"Allow","Principal":{"AWS":"arn:aws:iam::2:root"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}`),
		`{"Sid":"NoGet","Effect":"Deny","Action":"s3:GetObject","Resource":"*"}`)
	if f := find(t, eval(t, g), "arn:aws:iam::2:root", "s3:GetObject"); f.Result != verdict.Allow {
		t.Fatalf("%+v", f)
	}
}

func fixtureGraph(t *testing.T, dir string) *graph.Graph {
	t.Helper()
	g, _, err := loader.LoadTerraformPlan(filepath.Join(fixtures, dir, "plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func TestFixtureSCPThatDeniesGetObjectTurnsPassingIntoADeny(t *testing.T) {
	g := fixtureGraph(t, "passing")
	scp, _, err := loader.LoadSCP(filepath.Join(fixtures, "scp", "deny-get-object.json"))
	if err != nil {
		t.Fatal(err)
	}
	g.SCP = scp
	f := find(t, eval(t, g), appARN, "s3:GetObject")
	if f.Result != verdict.Deny || !reflect.DeepEqual(f.Evidence, []string{"scp:DenyGetObject", "session:not-applied", "rcp:not-applied"}) {
		t.Fatalf("%+v", f)
	}
}

func TestPassingFixtureWithItsOwnSCPStillAllows(t *testing.T) {
	g := fixtureGraph(t, "passing")
	scp, _, err := loader.LoadSCP(filepath.Join(fixtures, "passing", "scp.json"))
	if err != nil {
		t.Fatal(err)
	}
	g.SCP = scp
	f := find(t, eval(t, g), appARN, "s3:GetObject")
	if f.Result != verdict.Allow || !reflect.DeepEqual(f.Evidence, []string{"identity:ReadData", "bucket:AllowApp", "session:not-applied", "rcp:not-applied"}) {
		t.Fatalf("%+v", f)
	}
}

func TestBoundaryFixtureDeniesGetObject(t *testing.T) {
	fs := eval(t, fixtureGraph(t, "boundary"))
	f := find(t, fs, appARN, "s3:GetObject")
	if f.Result != verdict.Deny || !reflect.DeepEqual(f.Evidence, []string{"boundary:implicit-deny", "scp:not-applied", "session:not-applied", "rcp:not-applied"}) {
		t.Fatalf("%+v", f)
	}
	// PutObject is allowed by the boundary but the role has no identity allow for it.
	if f := find(t, fs, appARN, "s3:PutObject"); f.Result != verdict.Deny || !reflect.DeepEqual(f.Evidence, []string{"identity:implicit-deny", "scp:not-applied", "session:not-applied", "rcp:not-applied"}) {
		t.Fatalf("%+v", f)
	}
}

func TestEveryRoleFindingSaysWhetherTheSCPWasApplied(t *testing.T) {
	for _, withSCPFile := range []bool{false, true} {
		g := fixtureGraph(t, "passing")
		if withSCPFile {
			g.SCP = doc(`{"Sid":"S","Effect":"Deny","Action":"ec2:*","Resource":"*"}`)
		}
		for _, f := range eval(t, g) {
			has := false
			for _, e := range f.Evidence {
				if e == "scp:not-applied" {
					has = true
				}
			}
			if has == withSCPFile {
				t.Fatalf("scp file=%v but evidence %v", withSCPFile, f.Evidence)
			}
		}
	}
}

func TestGoldenVerdictsWithBoundaryAndSCP(t *testing.T) {
	cases := map[string]func(t *testing.T) *graph.Graph{
		"identity-passing-scp-deny": func(t *testing.T) *graph.Graph {
			g := fixtureGraph(t, "passing")
			scp, _, err := loader.LoadSCP(filepath.Join(fixtures, "scp", "deny-get-object.json"))
			if err != nil {
				t.Fatal(err)
			}
			g.SCP = scp
			return g
		},
		"identity-boundary": func(t *testing.T) *graph.Graph { return fixtureGraph(t, "boundary") },
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			v := verdict.New(eval(t, build(t)))
			path := filepath.Join(golden, name+".verdict.json")
			got, _ := json.MarshalIndent(v, "", "  ")
			got = append(got, '\n')
			if *update {
				if err := os.WriteFile(path, got, 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != string(want) {
				t.Fatalf("verdict differs from %s; rerun with -update if intended", path)
			}
		})
	}
}

// ---- v2: the data plane, session policies, and resource control policies ----

func v2TF(t *testing.T, name string) *graph.Graph {
	t.Helper()
	g, _, err := loader.LoadTerraformPlan(filepath.Join(fixtures, "v2", name, "plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func policyFile(t *testing.T, rel string, load func(string) (graph.RawPolicy, *loader.Report, error)) graph.RawPolicy {
	t.Helper()
	raw, _, err := load(filepath.Join(fixtures, rel))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func session(t *testing.T, name string) graph.RawPolicy {
	return policyFile(t, "session/"+name, loader.LoadSessionPolicy)
}

func rcp(t *testing.T, name string) graph.RawPolicy {
	return policyFile(t, "rcp/"+name, loader.LoadResourceControlPolicy)
}

func evalWith(t *testing.T, g *graph.Graph, o Options) []verdict.Finding {
	t.Helper()
	fs, err := Evaluate(g, o)
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

func pickByResource(t *testing.T, fs []verdict.Finding, subject, action string) verdict.Finding {
	t.Helper()
	return find(t, fs, subject, action)
}

var na = []string{"scp:not-applied", "session:not-applied", "rcp:not-applied"}

func ev(parts ...string) []string { return append(append([]string{}, parts...), na...) }

func TestV2PassingFixtureAllowsTheDataActionsForTheAppRole(t *testing.T) {
	fs := evalWith(t, v2TF(t, "passing"), Options{})
	cases := map[string][]string{
		"kms:Decrypt":                   ev("identity:UseKey", "key:EnableIAM"),
		"secretsmanager:GetSecretValue": ev("identity:ReadSecret", "secret:policy-absent"),
		"dynamodb:GetItem":              ev("identity:ReadOrders", "table:AppReads"),
		"s3:GetObject":                  ev("identity:ReadData", "bucket:AllowApp"),
	}
	for action, want := range cases {
		f := find(t, fs, appARN, action)
		if f.Result != verdict.Allow || !reflect.DeepEqual(f.Evidence, want) {
			t.Fatalf("%s: %+v\nwant evidence %v", action, f, want)
		}
	}
	// Every other action of those resources is denied for lack of an identity allow.
	for _, action := range []string{"kms:Encrypt", "kms:GenerateDataKey", "dynamodb:PutItem", "dynamodb:DeleteItem", "dynamodb:Query", "dynamodb:Scan"} {
		if f := find(t, fs, appARN, action); f.Result != verdict.Deny || f.Evidence[0] != "identity:implicit-deny" {
			t.Fatalf("%s: %+v", action, f)
		}
	}
	// 1 role x (4 S3 + 3 KMS + 1 Secrets Manager + 5 DynamoDB). The passing resource policies name no one else.
	if len(fs) != 13 {
		t.Fatalf("findings = %d, want 13", len(fs))
	}
}

func TestV2FailingFixtureAllowsOutsiders(t *testing.T) {
	fs := evalWith(t, v2TF(t, "failing"), Options{})
	other := "arn:aws:iam::222222222222:root"
	for subject, action := range map[string]string{other + "|kms": "kms:Decrypt", "*|secret": "secretsmanager:GetSecretValue", other + "|table": "dynamodb:GetItem"} {
		who := strings.Split(subject, "|")[0]
		f := find(t, fs, who, action)
		if f.Result != verdict.Allow || !reflect.DeepEqual(f.Evidence[len(f.Evidence)-1:], []string{"rcp:not-applied"}) {
			t.Fatalf("%s %s: %+v", who, action, f)
		}
	}
	if f := find(t, fs, other, "kms:Decrypt"); f.Evidence[0] != "key:AllowOtherAccountDecrypt" {
		t.Fatalf("%+v", f)
	}
	if f := find(t, fs, other, "kms:Encrypt"); f.Result != verdict.Deny || f.Evidence[0] != "key:implicit-deny" {
		t.Fatalf("%+v", f)
	}
	// The app role is still allowed by its own identity policy and the in-account statements.
	if f := find(t, fs, appARN, "dynamodb:GetItem"); f.Result != verdict.Allow || !reflect.DeepEqual(f.Evidence, ev("identity:ReadOrders")) {
		t.Fatalf("%+v", f)
	}
}

func TestChangeSetAndCDKGiveTheSameV2Results(t *testing.T) {
	summary := func(fs []verdict.Finding) []string {
		var out []string
		for _, f := range fs {
			out = append(out, f.Subject+" "+f.Action+" "+f.Result)
		}
		return out
	}
	opts := loader.CFNOptions{AccountID: "111111111111", Region: "eu-north-1"}
	for _, shape := range []string{"passing", "failing"} {
		want := summary(evalWith(t, v2TF(t, shape), Options{}))
		cfn, _, err := loader.LoadCloudFormationChangeSet(filepath.Join(fixtures, "v2/cloudformation", shape, "changeset.json"), filepath.Join(fixtures, "v2/cloudformation", shape, "template.json"), opts)
		if err != nil {
			t.Fatal(err)
		}
		cdk, _, err := loader.LoadCDKSynth(filepath.Join(fixtures, "v2/cdk", shape), loader.CFNOptions{})
		if err != nil {
			t.Fatal(err)
		}
		for name, g := range map[string]*graph.Graph{"change set": cfn, "cdk": cdk} {
			if got := summary(evalWith(t, g, Options{})); !reflect.DeepEqual(got, want) {
				t.Errorf("%s %s:\n got %v\nwant %v", name, shape, got, want)
			}
		}
	}
}

func TestAFixtureSessionPolicyDenyCoversDecryptGetSecretValueAndGetItem(t *testing.T) {
	fs := evalWith(t, v2TF(t, "passing"), Options{SessionPolicy: session(t, "deny-data.json")})
	for _, action := range []string{"kms:Decrypt", "secretsmanager:GetSecretValue", "dynamodb:GetItem"} {
		f := find(t, fs, appARN, action)
		if f.Result != verdict.Deny || f.Evidence[0] != "session:DenyDataPlane" {
			t.Fatalf("%s: %+v", action, f)
		}
		for _, e := range f.Evidence {
			if e == "session:not-applied" {
				t.Fatalf("a session policy was given but %s says it was not applied", action)
			}
		}
	}
	// S3 is not covered by that file and the session policy has no Allow for it: a session policy must also allow.
	if f := find(t, fs, appARN, "s3:GetObject"); f.Result != verdict.Deny || f.Evidence[0] != "session:implicit-deny" {
		t.Fatalf("%+v", f)
	}
}

func TestASessionPolicyThatAllowsKeepsTheAllow(t *testing.T) {
	fs := evalWith(t, v2TF(t, "passing"), Options{SessionPolicy: session(t, "allow-data.json")})
	f := find(t, fs, appARN, "kms:Decrypt")
	if f.Result != verdict.Allow || !reflect.DeepEqual(f.Evidence, []string{"identity:UseKey", "key:EnableIAM", "session:AllowDataPlane", "scp:not-applied", "rcp:not-applied"}) {
		t.Fatalf("%+v", f)
	}
}

func TestAFixtureRCPDenyCoversTheDataActionsForRolesAndOutsiders(t *testing.T) {
	pass := evalWith(t, v2TF(t, "passing"), Options{ResourceControlPolicy: rcp(t, "deny-data.json")})
	for _, action := range []string{"kms:Decrypt", "secretsmanager:GetSecretValue", "dynamodb:GetItem"} {
		f := find(t, pass, appARN, action)
		if f.Result != verdict.Deny || f.Evidence[0] != "rcp:DenyDataPlane" {
			t.Fatalf("%s: %+v", action, f)
		}
	}
	if f := find(t, pass, appARN, "s3:GetObject"); f.Result != verdict.Allow {
		t.Fatalf("an RCP that does not cover S3 changed the S3 result: %+v", f)
	}
	// An RCP is a resource perimeter: it denies outsiders too.
	fail := evalWith(t, v2TF(t, "failing"), Options{ResourceControlPolicy: rcp(t, "deny-data.json")})
	for who, action := range map[string]string{"arn:aws:iam::222222222222:root": "kms:Decrypt", "*": "secretsmanager:GetSecretValue"} {
		f := find(t, fail, who, action)
		if f.Result != verdict.Deny || f.Evidence[0] != "rcp:DenyDataPlane" {
			t.Fatalf("%s %s: %+v", who, action, f)
		}
	}
}

func TestEveryFindingSaysWhichLayersWereNotApplied(t *testing.T) {
	has := func(f verdict.Finding, e string) bool {
		for _, x := range f.Evidence {
			if x == e {
				return true
			}
		}
		return false
	}
	g := v2TF(t, "failing")
	none := evalWith(t, g, Options{})
	both := evalWith(t, g, Options{SessionPolicy: session(t, "allow-data.json"), ResourceControlPolicy: rcp(t, "deny-data.json")})
	for _, f := range none {
		role := strings.HasPrefix(f.Subject, "arn:aws:iam::111111111111:role/")
		if has(f, "rcp:not-applied") != true || has(f, "session:not-applied") != role || has(f, "scp:not-applied") != role {
			t.Fatalf("no files: %+v", f)
		}
	}
	for _, f := range both {
		if has(f, "rcp:not-applied") || has(f, "session:not-applied") {
			t.Fatalf("files given but a layer is marked not applied: %+v", f)
		}
	}
}

func TestKeyPolicySemantics(t *testing.T) {
	keyWorld := func(keyPolicy, identityStatements string) *graph.Graph {
		g := &graph.Graph{Version: 1, Resources: []graph.Resource{
			{Address: "aws_iam_role.r", Type: graph.TypeIAMRole, Name: "r", ARN: roleARN},
			{Address: "aws_kms_key.k", Type: graph.TypeKMSKey, ID: "k-1", Name: "alias/k", ARN: "arn:aws:kms:eu-north-1:1:key/k-1"},
		}}
		if keyPolicy != "" {
			g.Resources[1].Policy = doc(keyPolicy)
		}
		if identityStatements != "" {
			g.Resources = append(g.Resources, graph.Resource{Address: "aws_iam_role_policy.r", Type: graph.TypeIAMPolicy, Role: "r", Policy: doc(identityStatements)})
		}
		return g
	}
	root := `{"Sid":"Root","Effect":"Allow","Principal":{"AWS":"arn:aws:iam::1:root"},"Action":"kms:*","Resource":"*"}`
	direct := `{"Sid":"Direct","Effect":"Allow","Principal":{"AWS":"` + roleARN + `"},"Action":"kms:Decrypt","Resource":"*"}`
	other := `{"Sid":"Other","Effect":"Allow","Principal":{"AWS":"arn:aws:iam::1:role/other"},"Action":"kms:Decrypt","Resource":"*"}`
	idAllow := `{"Sid":"Use","Effect":"Allow","Action":"kms:Decrypt","Resource":"*"}`
	for name, c := range map[string]struct {
		key, id string
		want    string
		first   string
	}{
		"no key policy is unknown, not an allow":                    {"", idAllow, verdict.Unknown, "key:policy-absent"},
		"root delegates and identity allows":                        {root, idAllow, verdict.Allow, "identity:Use"},
		"root delegates but identity is silent":                     {root, "", verdict.Deny, "identity:implicit-deny"},
		"a direct grant needs no identity allow":                    {direct, "", verdict.Allow, "key:Direct"},
		"identity allows but the key policy does not name the role": {other, idAllow, verdict.Deny, "key:implicit-deny"},
		"the key policy names only someone else":                    {other, "", verdict.Deny, "key:implicit-deny"},
		"a key policy Deny wins over everything":                    {root + `,{"Sid":"No","Effect":"Deny","Principal":"*","Action":"kms:Decrypt","Resource":"*"}`, idAllow, verdict.Deny, "key:No"},
		"anyone is a direct grant":                                  {`{"Sid":"Any","Effect":"Allow","Principal":"*","Action":"kms:Decrypt","Resource":"*"}`, "", verdict.Allow, "key:Any"},
		"a conditional direct grant is unknown":                     {`{"Sid":"C","Effect":"Allow","Principal":{"AWS":"` + roleARN + `"},"Action":"kms:Decrypt","Resource":"*","Condition":{"Bool":{"x":"y"}}}`, "", verdict.Unknown, "key:C"},
	} {
		fs := evalWith(t, keyWorld(c.key, c.id), Options{})
		f := find(t, fs, roleARN, "kms:Decrypt")
		if f.Result != c.want || f.Evidence[0] != c.first {
			t.Errorf("%s: %+v, want %s starting %q", name, f, c.want, c.first)
		}
	}
}

func TestSecretAndTablePolicies(t *testing.T) {
	g := &graph.Graph{Version: 1, Resources: []graph.Resource{
		{Address: "aws_iam_role.r", Type: graph.TypeIAMRole, Name: "r", ARN: roleARN},
		{Address: "aws_secretsmanager_secret.s", Type: graph.TypeSecret, Name: "app/db", ARN: "arn:aws:secretsmanager:eu-north-1:1:secret:app/db-AbCdEf",
			Policy: doc(`{"Sid":"DenyAll","Effect":"Deny","Principal":"*","Action":"secretsmanager:GetSecretValue","Resource":"*"}`)},
		{Address: "aws_dynamodb_table.t", Type: graph.TypeDynamoDBTable, Name: "orders", ARN: "arn:aws:dynamodb:eu-north-1:1:table/orders"},
		{Address: "aws_iam_role_policy.r", Type: graph.TypeIAMPolicy, Role: "r", Policy: doc(
			`{"Sid":"Secret","Effect":"Allow","Action":"secretsmanager:GetSecretValue","Resource":"arn:aws:secretsmanager:eu-north-1:1:secret:app/db-*"},
			 {"Sid":"Table","Effect":"Allow","Action":"dynamodb:*","Resource":"arn:aws:dynamodb:eu-north-1:1:table/orders"}`)},
	}}
	fs := evalWith(t, g, Options{})
	if f := find(t, fs, roleARN, "secretsmanager:GetSecretValue"); f.Result != verdict.Deny || f.Evidence[0] != "secret:DenyAll" {
		t.Fatalf("a secret policy Deny must win: %+v", f)
	}
	for _, a := range DynamoDBActions {
		f := find(t, fs, roleARN, a)
		if f.Result != verdict.Allow || !reflect.DeepEqual(f.Evidence, ev("identity:Table", "table:policy-absent")) {
			t.Fatalf("%s: %+v", a, f)
		}
	}
}

func TestAResourceWithNoARNIsJudgedAgainstItsWholeFamily(t *testing.T) {
	g := &graph.Graph{Version: 1, Resources: []graph.Resource{
		{Address: "aws_iam_role.r", Type: graph.TypeIAMRole, Name: "r", ARN: roleARN},
		{Address: "aws_secretsmanager_secret.s", Type: graph.TypeSecret, Name: "app/db"},
		{Address: "aws_iam_role_policy.r", Type: graph.TypeIAMPolicy, Role: "r", Policy: doc(
			`{"Sid":"Pattern","Effect":"Allow","Action":"secretsmanager:GetSecretValue","Resource":"arn:aws:secretsmanager:*:*:secret:app/db-*"}`)},
	}}
	f := find(t, evalWith(t, g, Options{}), roleARN, "secretsmanager:GetSecretValue")
	if f.Result != verdict.Allow || f.Resource != "secret:app/db" {
		t.Fatalf("%+v", f)
	}
	// A statement naming one literal ARN cannot be matched to a resource whose ARN the plan does not give.
	g.Resources[2].Policy = doc(`{"Sid":"Literal","Effect":"Allow","Action":"secretsmanager:GetSecretValue","Resource":"arn:aws:secretsmanager:eu-north-1:1:secret:app/db-AbCdEf"}`)
	if f := find(t, evalWith(t, g, Options{}), roleARN, "secretsmanager:GetSecretValue"); f.Result != verdict.Unknown {
		t.Fatalf("%+v", f)
	}
}

func TestSessionAndRCPAllowListAndConditions(t *testing.T) {
	g := keyAllowWorld()
	// An RCP of Allow statements is an allow-list: it must allow too.
	f := find(t, evalWith(t, g, Options{ResourceControlPolicy: doc(`{"Sid":"OnlyEncrypt","Effect":"Allow","Principal":"*","Action":"kms:Encrypt","Resource":"*"}`)}), roleARN, "kms:Decrypt")
	if f.Result != verdict.Deny || f.Evidence[0] != "rcp:implicit-deny" {
		t.Fatalf("%+v", f)
	}
	// A conditional Deny in the session policy cannot be decided offline.
	f = find(t, evalWith(t, g, Options{SessionPolicy: doc(`{"Sid":"A","Effect":"Allow","Action":"kms:*","Resource":"*"},
		{"Sid":"Cond","Effect":"Deny","Action":"kms:Decrypt","Resource":"*","Condition":{"StringEquals":{"aws:SourceVpce":"vpce-1"}}}`)}), roleARN, "kms:Decrypt")
	if f.Result != verdict.Unknown || f.Evidence[0] != "session:Cond" {
		t.Fatalf("%+v", f)
	}
	// A condition on a fact the graph holds is decided. The key is in eu-north-1.
	session := func(effect, op, region string) Options {
		return Options{SessionPolicy: doc(`{"Sid":"A","Effect":"Allow","Action":"kms:*","Resource":"*"},
		{"Sid":"Cond","Effect":"` + effect + `","Action":"kms:Decrypt","Resource":"*","Condition":{"` + op + `":{"aws:RequestedRegion":"` + region + `"}}}`)}
	}
	if f := find(t, evalWith(t, g, session("Deny", "StringNotEquals", "eu-north-1")), roleARN, "kms:Decrypt"); f.Result != verdict.Allow {
		t.Fatalf("a Deny whose condition is false does not apply: %+v", f)
	}
	if f := find(t, evalWith(t, g, session("Deny", "StringNotEquals", "us-east-1")), roleARN, "kms:Decrypt"); f.Result != verdict.Deny || f.Evidence[0] != "session:Cond" {
		t.Fatalf("a Deny whose condition is true wins: %+v", f)
	}
	// An operator outside the closed set stays undecided.
	if f := find(t, evalWith(t, g, session("Deny", "StringLike", "eu-*")), roleARN, "kms:Decrypt"); f.Result != verdict.Unknown {
		t.Fatalf("StringLike: %+v", f)
	}
	// A session policy file that cannot be read is an error, not a pass.
	if _, err := Evaluate(g, Options{SessionPolicy: json.RawMessage(`{"Statement":[{"Effect":"Bad","Action":"*"}]}`)}); err == nil || !strings.Contains(err.Error(), "session policy") {
		t.Fatalf("err = %v", err)
	}
	if _, err := Evaluate(g, Options{ResourceControlPolicy: json.RawMessage(`{"Statement":[{"Effect":"Bad","Action":"*"}]}`)}); err == nil || !strings.Contains(err.Error(), "resource control policy") {
		t.Fatalf("err = %v", err)
	}
}

func keyAllowWorld() *graph.Graph {
	return &graph.Graph{Version: 1, Resources: []graph.Resource{
		{Address: "aws_iam_role.r", Type: graph.TypeIAMRole, Name: "r", ARN: roleARN},
		{Address: "aws_kms_key.k", Type: graph.TypeKMSKey, ID: "k-1", ARN: "arn:aws:kms:eu-north-1:1:key/k-1",
			Policy: doc(`{"Sid":"Root","Effect":"Allow","Principal":{"AWS":"arn:aws:iam::1:root"},"Action":"kms:*","Resource":"*"}`)},
		{Address: "aws_iam_role_policy.r", Type: graph.TypeIAMPolicy, Role: "r", Policy: doc(`{"Sid":"Use","Effect":"Allow","Action":"kms:*","Resource":"*"}`)},
	}}
}

func TestV2VerdictsAreOrderedAndGolden(t *testing.T) {
	cases := map[string]func(t *testing.T) []verdict.Finding{
		"identity-v2-passing": func(t *testing.T) []verdict.Finding { return evalWith(t, v2TF(t, "passing"), Options{}) },
		"identity-v2-failing": func(t *testing.T) []verdict.Finding { return evalWith(t, v2TF(t, "failing"), Options{}) },
		"identity-v2-session-deny": func(t *testing.T) []verdict.Finding {
			return evalWith(t, v2TF(t, "passing"), Options{SessionPolicy: session(t, "deny-data.json")})
		},
		"identity-v2-rcp-deny": func(t *testing.T) []verdict.Finding {
			return evalWith(t, v2TF(t, "failing"), Options{ResourceControlPolicy: rcp(t, "deny-data.json")})
		},
	}
	for name, run := range cases {
		t.Run(name, func(t *testing.T) {
			fs := run(t)
			sorted := append([]verdict.Finding{}, fs...)
			verdict.Sort(sorted)
			if !reflect.DeepEqual(fs, sorted) {
				t.Fatal("not in verdict order")
			}
			v := verdict.New(fs)
			path := filepath.Join(golden, name+".verdict.json")
			got, _ := json.MarshalIndent(v, "", "  ")
			got = append(got, '\n')
			if *update {
				if err := os.WriteFile(path, got, 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != string(want) {
				t.Fatalf("verdict differs from %s; rerun with -update if intended", path)
			}
		})
	}
}

func TestTargetsListsEveryJudgedResourceWithItsNames(t *testing.T) {
	ts, err := Targets(v2TF(t, "passing"))
	if err != nil {
		t.Fatal(err)
	}
	byKind := map[string]Target{}
	for _, x := range ts {
		byKind[x.Kind] = x
	}
	if k := byKind[KindKey]; k.Name != "alias/app-data" || !reflect.DeepEqual(k.Names, []string{"alias/app-data", "1234abcd-12ab-34cd-56ef-1234567890ab"}) || !strings.HasPrefix(k.Ref, "arn:aws:kms:") {
		t.Fatalf("%+v", k)
	}
	if byKind[KindBucket].Name != "sightline-data" || byKind[KindSecret].Name != "app/db" || byKind[KindTable].Name != "orders" {
		t.Fatalf("%+v", byKind)
	}
	if KindOfAction("kms:Decrypt") != KindKey || KindOfAction("dynamodb:Scan") != KindTable || KindOfAction("secretsmanager:GetSecretValue") != KindSecret || KindOfAction("s3:GetObject") != KindBucket || KindOfAction("ec2:Run") != "" {
		t.Fatal("KindOfAction")
	}
}

// ---- stacked SCPs and RCPs, and a session policy bound to a role (decision 0008) ----

func kmsDecrypt(t *testing.T, g *graph.Graph, o Options) verdict.Finding {
	t.Helper()
	return find(t, evalWith(t, g, o), roleARN, "kms:Decrypt")
}

func TestStackedSCPsAreLayersAndEveryLayerCounts(t *testing.T) {
	allowKMS := doc(`{"Sid":"A","Effect":"Allow","Action":"kms:*","Resource":"*"}`)
	allowS3 := doc(`{"Sid":"B","Effect":"Allow","Action":"s3:*","Resource":"*"}`)
	denyKMS := doc(`{"Sid":"D","Effect":"Deny","Action":"kms:Decrypt","Resource":"*"}`)
	g := func() *graph.Graph { return keyAllowWorld() }

	// One file: the evidence is unchanged, scp:<sid>.
	one := kmsDecrypt(t, g(), Options{SCPs: []graph.RawPolicy{allowKMS}})
	if one.Result != verdict.Allow || !containsEv(one, "scp:A") || containsEv(one, "scp:1:A") || containsEv(one, "scp:not-applied") {
		t.Fatalf("%+v", one)
	}
	// Two layers that both allow: allowed, and each layer is named.
	two := kmsDecrypt(t, g(), Options{SCPs: []graph.RawPolicy{allowKMS, allowKMS}})
	if two.Result != verdict.Allow || !containsEv(two, "scp:1:A") || !containsEv(two, "scp:2:A") {
		t.Fatalf("%+v", two)
	}
	// An allow-list layer that does not allow the action denies: allows intersect across layers.
	missing := kmsDecrypt(t, g(), Options{SCPs: []graph.RawPolicy{allowKMS, allowS3}})
	if missing.Result != verdict.Deny || !containsEv(missing, "scp:2:implicit-deny") {
		t.Fatalf("%+v", missing)
	}
	// An explicit Deny in any layer denies, wherever it sits.
	for name, layers := range map[string][]graph.RawPolicy{"first": {denyKMS, allowKMS}, "last": {allowKMS, denyKMS}} {
		f := kmsDecrypt(t, g(), Options{SCPs: layers})
		if f.Result != verdict.Deny || !containsEv(f, "scp:") || !containsEv(f, ":D") {
			t.Errorf("deny in the %s layer: %+v", name, f)
		}
	}
	// A layer of Denies only is a deny-list: it does not need an Allow.
	if f := kmsDecrypt(t, g(), Options{SCPs: []graph.RawPolicy{allowKMS, doc(`{"Sid":"D","Effect":"Deny","Action":"s3:*","Resource":"*"}`)}}); f.Result != verdict.Allow {
		t.Fatalf("%+v", f)
	}
	// g.SCP is the first layer and Options.SCPs the rest.
	gg := g()
	gg.SCP = allowKMS
	if f := kmsDecrypt(t, gg, Options{SCPs: []graph.RawPolicy{allowS3}}); f.Result != verdict.Deny || !containsEv(f, "scp:2:implicit-deny") {
		t.Fatalf("%+v", f)
	}
	// A layer that cannot be read is an error that names it.
	if _, err := Evaluate(g(), Options{SCPs: []graph.RawPolicy{allowKMS, json.RawMessage(`{"Statement":[{"Effect":"Bad","Action":"*"}]}`)}}); err == nil || !strings.Contains(err.Error(), "scp 2") {
		t.Fatalf("err = %v", err)
	}
}

func TestStackedRCPsApplyToRolesAndToExternalPrincipals(t *testing.T) {
	allowKMS := doc(`{"Sid":"A","Effect":"Allow","Principal":"*","Action":"kms:*","Resource":"*"}`)
	denyOthers := doc(`{"Sid":"D","Effect":"Deny","Principal":"*","Action":"kms:Decrypt","Resource":"*","Condition":{"StringNotEquals":{"aws:PrincipalAccount":"1"}}}`)
	allowS3 := doc(`{"Sid":"B","Effect":"Allow","Principal":"*","Action":"s3:*","Resource":"*"}`)
	g := keyAllowWorld()
	if f := kmsDecrypt(t, g, Options{RCPs: []graph.RawPolicy{allowKMS, allowKMS}}); f.Result != verdict.Allow || !containsEv(f, "rcp:1:A") || !containsEv(f, "rcp:2:A") {
		t.Fatalf("%+v", f)
	}
	if f := kmsDecrypt(t, g, Options{ResourceControlPolicy: allowKMS, RCPs: []graph.RawPolicy{allowS3}}); f.Result != verdict.Deny || !containsEv(f, "rcp:2:implicit-deny") {
		t.Fatalf("%+v", f)
	}
	// The role is in account 1, so a Deny for every other account does not apply to it.
	if f := kmsDecrypt(t, g, Options{RCPs: []graph.RawPolicy{allowKMS, denyOthers}}); f.Result != verdict.Allow {
		t.Fatalf("%+v", f)
	}
	// An external principal in the key policy is judged against every RCP layer.
	ext := keyAllowWorld()
	set := func(r *graph.Resource) {
		r.Policy = doc(`{"Sid":"Partner","Effect":"Allow","Principal":{"AWS":"arn:aws:iam::2:root"},"Action":"kms:Decrypt","Resource":"*"}`)
	}
	for i := range ext.Resources {
		if ext.Resources[i].Type == graph.TypeKMSKey {
			set(&ext.Resources[i])
		}
	}
	const partner = "arn:aws:iam::2:root"
	if f := find(t, evalWith(t, ext, Options{RCPs: []graph.RawPolicy{allowKMS, denyOthers}}), partner, "kms:Decrypt"); f.Result != verdict.Deny || !containsEv(f, "rcp:2:D") {
		t.Fatalf("%+v", f)
	}
	if f := find(t, evalWith(t, ext, Options{RCPs: []graph.RawPolicy{allowKMS, allowS3}}), partner, "kms:Decrypt"); f.Result != verdict.Deny || !containsEv(f, "rcp:2:implicit-deny") {
		t.Fatalf("%+v", f)
	}
}

func TestASessionPolicyBoundToARoleAppliesToThatRoleOnly(t *testing.T) {
	denyKMS := doc(`{"Sid":"S","Effect":"Allow","Action":"s3:*","Resource":"*"}`) // an allow-list with no KMS
	g := keyAllowWorld()
	g.Resources = append(g.Resources,
		graph.Resource{Address: "aws_iam_role.other", Type: graph.TypeIAMRole, Name: "other", ARN: "arn:aws:iam::1:role/other"},
		graph.Resource{Address: "aws_iam_role_policy.other", Type: graph.TypeIAMPolicy, Role: "other", Policy: doc(`{"Sid":"Use","Effect":"Allow","Action":"kms:*","Resource":"*"}`)})
	const other = "arn:aws:iam::1:role/other"
	for name, role := range map[string]string{"by name": "r", "by ARN": roleARN} {
		fs := evalWith(t, g, Options{SessionBindings: []SessionBinding{{Role: role, Policy: denyKMS}}})
		bound := find(t, fs, roleARN, "kms:Decrypt")
		if bound.Result != verdict.Deny || !containsEv(bound, "session:implicit-deny") || containsEv(bound, "session:not-applied") {
			t.Errorf("%s, bound role: %+v", name, bound)
		}
		free := find(t, fs, other, "kms:Decrypt")
		if free.Result != verdict.Allow || !containsEv(free, "session:not-applied") {
			t.Errorf("%s, other role: %+v", name, free)
		}
	}
	// A policy for every role still applies to every role.
	fs := evalWith(t, g, Options{SessionPolicy: denyKMS})
	for _, r := range []string{roleARN, other} {
		if f := find(t, fs, r, "kms:Decrypt"); f.Result != verdict.Deny || !containsEv(f, "session:implicit-deny") {
			t.Errorf("%s: %+v", r, f)
		}
	}
	// A binding that cannot be read is an error.
	if _, err := Evaluate(g, Options{SessionBindings: []SessionBinding{{Role: "r", Policy: json.RawMessage(`{"Statement":[{"Effect":"Bad","Action":"*"}]}`)}}}); err == nil || !strings.Contains(err.Error(), "session policy") {
		t.Fatalf("err = %v", err)
	}
}

func containsEv(f verdict.Finding, sub string) bool {
	for _, e := range f.Evidence {
		if strings.Contains(e, sub) {
			return true
		}
	}
	return false
}

func TestS3RequestedRegionConditionEvaluatesFromBucketRegion(t *testing.T) {
	g := world(`{"Sid":"Read","Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}`, "")
	g.Resources[0].Region = "eu-north-1"
	scpDenyNonEU := doc(`{"Sid":"DenyOutsideEU","Effect":"Deny","Action":"s3:*","Resource":"*","Condition":{"StringNotEquals":{"aws:RequestedRegion":"eu-north-1"}}}`)
	scpDenyEU := doc(`{"Sid":"DenyEU","Effect":"Deny","Action":"s3:*","Resource":"*","Condition":{"StringEquals":{"aws:RequestedRegion":"eu-north-1"}}}`)

	if f := find(t, evalWith(t, g, Options{SCPs: []graph.RawPolicy{scpDenyNonEU}}), roleARN, "s3:GetObject"); f.Result != verdict.Allow {
		t.Fatalf("bucket in allowed region should be Allow, got %+v", f)
	}
	if f := find(t, evalWith(t, g, Options{SCPs: []graph.RawPolicy{scpDenyEU}}), roleARN, "s3:GetObject"); f.Result != verdict.Deny {
		t.Fatalf("bucket in denied region should be Deny, got %+v", f)
	}
}

func TestCrossAccountDirectBucketGrantStillRequiresIdentityAllow(t *testing.T) {
	g := world("", `{"Sid":"B","Effect":"Allow","Principal":{"AWS":"`+roleARN+`"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}`)
	g.Resources[0].AccountID = "222222222222" // bucket in another account
	if f := result(t, g, "s3:GetObject"); f.Result != verdict.Deny {
		t.Fatalf("cross-account direct grant without identity allow must Deny, got %+v", f)
	}
}

func TestDirectBucketGrantWithUnknownAccountIsUnknown(t *testing.T) {
	g := world("", `{"Sid":"B","Effect":"Allow","Principal":{"AWS":"`+roleARN+`"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}`)
	if f := result(t, g, "s3:GetObject"); f.Result != verdict.Unknown {
		t.Fatalf("unknown bucket account must not allow or deny a direct grant, got %+v", f)
	}
}

func TestTargetsSurfacesUnreadablePoliciesWithoutDroppingOtherTargets(t *testing.T) {
	g := &graph.Graph{Version: 1, Resources: []graph.Resource{
		{Address: "aws_s3_bucket.b", Type: graph.TypeS3Bucket, Name: "b", ARN: "arn:aws:s3:::b"},
		{Address: "aws_kms_key.bad", Type: graph.TypeKMSKey, ID: "k1", Name: "alias/k1", Policy: json.RawMessage(`{"Statement":[{"Effect":"Bogus","Action":"*"}]}`)},
	}}
	ts, err := Targets(g)
	if err == nil {
		t.Fatal("expected parse error from Targets")
	}
	if len(ts) != 2 {
		t.Fatalf("expected both targets despite parse error, got %+v", ts)
	}
	if len(ts[1].UnreadablePolicies) != 1 || ts[1].UnreadablePolicies[0] != "aws_kms_key.bad" {
		t.Fatalf("expected unreadable policy address on key target, got %+v", ts[1])
	}
}
