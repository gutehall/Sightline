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
	fs, err := EvaluateS3(g)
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
	if f.Result != verdict.Allow || !reflect.DeepEqual(f.Evidence, []string{"ReadData", "AllowApp"}) {
		t.Fatalf("%+v", f)
	}
	for _, a := range []string{"s3:PutObject", "s3:DeleteObject", "s3:ListBucket"} {
		if f := find(t, fs, appARN, a); f.Result != verdict.Deny || !reflect.DeepEqual(f.Evidence, []string{"implicit-deny"}) {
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
	if f.Result != verdict.Allow || !reflect.DeepEqual(f.Evidence, []string{"AllowOtherAccount"}) {
		t.Fatalf("%+v", f)
	}
	if f := find(t, fs, other, "s3:PutObject"); f.Result != verdict.Deny {
		t.Fatalf("%+v", f)
	}
	if f := find(t, fs, appARN, "s3:GetObject"); f.Result != verdict.Allow || !reflect.DeepEqual(f.Evidence, []string{"ReadData"}) {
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
	if f := result(t, g, "s3:DeleteObject"); f.Result != verdict.Deny || !reflect.DeepEqual(f.Evidence, []string{"IdDeny"}) {
		t.Fatalf("identity deny: %+v", f)
	}
	if f := result(t, g, "s3:PutObject"); f.Result != verdict.Deny || !reflect.DeepEqual(f.Evidence, []string{"BucketDeny"}) {
		t.Fatalf("bucket deny: %+v", f)
	}
	if f := result(t, g, "s3:GetObject"); f.Result != verdict.Allow {
		t.Fatalf("get: %+v", f)
	}
}

func TestMissingIdentityAllowDeniesEvenWithBucketAllow(t *testing.T) {
	g := world("", `{"Sid":"B","Effect":"Allow","Principal":{"AWS":"`+roleARN+`"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}`)
	if f := result(t, g, "s3:GetObject"); f.Result != verdict.Deny || !reflect.DeepEqual(f.Evidence, []string{"implicit-deny"}) {
		t.Fatalf("%+v", f)
	}
}

func TestEvidenceUsesPolicyAddressWhenThereIsNoSid(t *testing.T) {
	g := world(`{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}`, "")
	if f := result(t, g, "s3:GetObject"); f.Result != verdict.Allow || !reflect.DeepEqual(f.Evidence, []string{"aws_iam_role_policy.r"}) {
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
		if f := result(t, g, "s3:GetObject"); f.Result != verdict.Unknown || !reflect.DeepEqual(f.Evidence, []string{"P"}) {
			t.Fatalf("%+v", f)
		}
	})
	t.Run("deny scoped to a prefix", func(t *testing.T) {
		g := world(`{"Sid":"A","Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"},
		            {"Sid":"D","Effect":"Deny","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/secret/*"}`, "")
		if f := result(t, g, "s3:GetObject"); f.Result != verdict.Unknown || !reflect.DeepEqual(f.Evidence, []string{"D"}) {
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
		if f := result(t, g, "s3:GetObject"); f.Result != verdict.Unknown || !reflect.DeepEqual(f.Evidence, []string{"D"}) {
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
	if f := result(t, g, "s3:GetObject"); f.Result != verdict.Unknown || !reflect.DeepEqual(f.Evidence, []string{"attachment:arn:aws:iam::aws:policy/AmazonS3FullAccess"}) {
		t.Fatalf("%+v", f)
	}
}

func TestManagedPolicyInTheGraphIsApplied(t *testing.T) {
	g := world("", "")
	g.Resources = append(g.Resources,
		graph.Resource{Address: "aws_iam_policy.p", Type: graph.TypeIAMPolicy, Name: "p", ARN: "arn:aws:iam::1:policy/p",
			Policy: doc(`{"Sid":"M","Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}`)},
		graph.Resource{Address: "att", Type: graph.TypeIAMPolicyAttach, Role: "r", PolicyARN: "arn:aws:iam::1:policy/p"})
	if f := result(t, g, "s3:GetObject"); f.Result != verdict.Allow || !reflect.DeepEqual(f.Evidence, []string{"M"}) {
		t.Fatalf("%+v", f)
	}
}

func TestPublicBucketPolicyYieldsAnAnyoneFinding(t *testing.T) {
	g := world("", `{"Sid":"Public","Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}`)
	f := find(t, eval(t, g), "*", "s3:GetObject")
	if f.Result != verdict.Allow || !reflect.DeepEqual(f.Evidence, []string{"Public"}) {
		t.Fatalf("%+v", f)
	}
	// Everyone includes the role, but the role has no identity allow, so it stays denied.
	if f := result(t, g, "s3:GetObject"); f.Result != verdict.Deny {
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
	if f := result(t, g, "s3:GetObject"); f.Result != verdict.Deny || !reflect.DeepEqual(f.Evidence, []string{"D"}) {
		t.Fatalf("%+v", f)
	}
}

func TestMalformedPolicyIsAnError(t *testing.T) {
	g := world("", "")
	g.Resources = append(g.Resources, graph.Resource{Address: "bad", Type: graph.TypeS3BucketPolicy, Bucket: "b", Policy: json.RawMessage(`{"Statement":[{"Effect":"Maybe","Action":"s3:*"}]}`)})
	if _, err := EvaluateS3(g); err == nil || !strings.Contains(err.Error(), "bad") {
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
