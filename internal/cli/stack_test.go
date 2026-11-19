package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gutehall/Sightline/internal/verdict"
)

// Decision 0008: repeated --scp and --rcp files stack as layers, and a session policy can name the role it binds to.

func writePolicy(t *testing.T, name, doc string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func appFinding(t *testing.T, v verdict.Verdict, action string) verdict.Finding {
	t.Helper()
	for _, f := range v.Findings {
		if f.Kind == "identity" && f.Subject == "arn:aws:iam::111111111111:role/app" && f.Action == action {
			return f
		}
	}
	t.Fatalf("no finding for the app role and %s", action)
	return verdict.Finding{}
}

func evidenceHas(f verdict.Finding, sub string) bool {
	for _, e := range f.Evidence {
		if strings.Contains(e, sub) {
			return true
		}
	}
	return false
}

const (
	allowAll  = `{"Statement":[{"Sid":"All","Effect":"Allow","Action":"*","Resource":"*"}]}`
	allowOnly = `{"Statement":[{"Sid":"OnlyEC2","Effect":"Allow","Action":"ec2:*","Resource":"*"}]}`
	denyGet   = `{"Statement":[{"Sid":"DenyGet","Effect":"Deny","Action":"s3:GetObject","Resource":"*"}]}`
)

func TestRepeatedSCPFilesStackAsLayers(t *testing.T) {
	plan := v2("passing", "plan.json")
	a, b, c := writePolicy(t, "a.json", allowAll), writePolicy(t, "b.json", allowOnly), writePolicy(t, "c.json", denyGet)

	// One file: the evidence is scp:<sid>, as before.
	_, v, _, _ := review(t, plan, "--rules", v2Rules, "--scp", a)
	if f := appFinding(t, v, "s3:GetObject"); f.Result != verdict.Allow || !evidenceHas(f, "scp:All") || evidenceHas(f, "scp:1:") {
		t.Fatalf("one file: %+v", f)
	}
	// Two layers that both allow: each is named.
	_, v, _, _ = review(t, plan, "--rules", v2Rules, "--scp", a, "--scp", a)
	if f := appFinding(t, v, "s3:GetObject"); f.Result != verdict.Allow || !evidenceHas(f, "scp:1:All") || !evidenceHas(f, "scp:2:All") {
		t.Fatalf("two layers: %+v", f)
	}
	// A second allow-list layer that does not allow the action denies. The last file does not replace the first.
	_, v, _, _ = review(t, plan, "--rules", v2Rules, "--scp", a, "--scp", b)
	if f := appFinding(t, v, "s3:GetObject"); f.Result != verdict.Deny || !evidenceHas(f, "scp:2:implicit-deny") {
		t.Fatalf("allow-list layer: %+v", f)
	}
	// A Deny in any layer denies, wherever it sits in the order.
	for _, order := range [][]string{{c, a}, {a, c}} {
		_, v, _, _ = review(t, plan, "--rules", v2Rules, "--scp", order[0], "--scp", order[1])
		if f := appFinding(t, v, "s3:GetObject"); f.Result != verdict.Deny || !evidenceHas(f, ":DenyGet") {
			t.Fatalf("deny layer %v: %+v", order, f)
		}
	}
	// With no file the layer is not applied.
	_, v, _, _ = review(t, plan, "--rules", v2Rules)
	if f := appFinding(t, v, "s3:GetObject"); !evidenceHas(f, "scp:not-applied") {
		t.Fatalf("no file: %+v", f)
	}
	// A missing or invalid layer still exits 2, whichever position it holds.
	bad := writePolicy(t, "bad.json", `{"nope":true}`)
	for _, files := range [][]string{{a, filepath.Join(t.TempDir(), "missing.json")}, {bad, a}} {
		if code, _, _, errout := review(t, plan, "--rules", v2Rules, "--scp", files[0], "--scp", files[1]); code != ExitUsage {
			t.Fatalf("exit %d\n%s", code, errout)
		}
	}
}

func TestRepeatedRCPFilesStackAsLayers(t *testing.T) {
	plan := v2("passing", "plan.json")
	rcp := func(sid, effect, action string) string {
		return `{"Statement":[{"Sid":"` + sid + `","Effect":"` + effect + `","Principal":"*","Action":"` + action + `","Resource":"*"}]}`
	}
	a, b := writePolicy(t, "a.json", rcp("AllowS3", "Allow", "s3:*")), writePolicy(t, "b.json", rcp("AllowKMS", "Allow", "kms:*"))
	_, v, _, _ := review(t, plan, "--rules", v2Rules, "--rcp", a, "--rcp", a)
	if f := appFinding(t, v, "s3:GetObject"); f.Result != verdict.Allow || !evidenceHas(f, "rcp:1:AllowS3") || !evidenceHas(f, "rcp:2:AllowS3") {
		t.Fatalf("%+v", f)
	}
	_, v, _, _ = review(t, plan, "--rules", v2Rules, "--rcp", a, "--rcp", b)
	if f := appFinding(t, v, "s3:GetObject"); f.Result != verdict.Deny || !evidenceHas(f, "rcp:2:implicit-deny") {
		t.Fatalf("%+v", f)
	}
}

func TestASessionPolicyCanNameTheRoleItBindsTo(t *testing.T) {
	plan := v2("passing", "plan.json")
	deny := fx("session", "deny-data.json")
	allow := fx("session", "allow-data.json")

	_, bare, _, _ := review(t, plan, "--rules", v2Rules, "--session-policy", deny)
	for _, role := range []string{"app", "arn:aws:iam::111111111111:role/app"} {
		code, bound, _, errout := review(t, plan, "--rules", v2Rules, "--session-policy", role+"="+deny)
		if code == ExitUsage {
			t.Fatalf("%s: exit %d\n%s", role, code, errout)
		}
		for _, action := range []string{"s3:GetObject", "kms:Decrypt", "secretsmanager:GetSecretValue", "dynamodb:GetItem"} {
			if a, b := appFinding(t, bare, action), appFinding(t, bound, action); a.Result != b.Result || strings.Join(a.Evidence, ",") != strings.Join(b.Evidence, ",") {
				t.Errorf("%s %s: bound %+v, bare %+v", role, action, b, a)
			}
		}
	}
	// A bare file keeps its meaning and its evidence.
	if f := appFinding(t, bare, "kms:Decrypt"); evidenceHas(f, "session:not-applied") {
		t.Fatalf("%+v", f)
	}
	// Invalid input exits 2: a role that is not in the plan, two files for one role, a bare file beside a binding.
	for name, args := range map[string][]string{
		"unknown role":            {"--session-policy", "ghost=" + deny},
		"one role twice":          {"--session-policy", "app=" + deny, "--session-policy", "app=" + allow},
		"role by name and by ARN": {"--session-policy", "app=" + deny, "--session-policy", "arn:aws:iam::111111111111:role/app=" + allow},
		"bare beside a binding":   {"--session-policy", deny, "--session-policy", "app=" + allow},
		"two bare files":          {"--session-policy", deny, "--session-policy", allow},
		"binding to a bad file":   {"--session-policy", "app=" + filepath.Join(t.TempDir(), "missing.json")},
	} {
		code, _, out, errout := review(t, append([]string{plan, "--rules", v2Rules}, args...)...)
		if code != ExitUsage || out != "" {
			t.Errorf("%s: exit %d\n%s", name, code, errout)
		}
	}
}
