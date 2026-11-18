package loader

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadSCPFromAFixtureFile(t *testing.T) {
	raw, rep, err := LoadSCP(filepath.Join(fixtures, "scp", "deny-get-object.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct{ Statement []struct{ Sid string } }
	if err := json.Unmarshal(raw, &doc); err != nil || doc.Statement[0].Sid != "DenyGetObject" {
		t.Fatalf("doc = %s err = %v", raw, err)
	}
	if len(rep.Dropped) != 0 {
		t.Fatalf("dropped = %+v", rep.Dropped)
	}
}

func TestSCPInvalidInput(t *testing.T) {
	for name, in := range map[string]string{
		"not json":     "nope",
		"no statement": `{"Version":"2012-10-17"}`,
		"empty":        "",
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := ParseSCP([]byte(in)); !errors.Is(err, ErrInvalidPlan) {
				t.Fatalf("err = %v, want ErrInvalidPlan", err)
			}
		})
	}
	if _, _, err := LoadSCP("does-not-exist.json"); err == nil || errors.Is(err, ErrInvalidPlan) {
		t.Fatalf("missing file err = %v", err)
	}
}

func TestSCPSecretValuesAreDropped(t *testing.T) {
	in := `{"Statement":[{"Effect":"Deny","Action":"s3:*","Resource":"*","Sid":"` + akia + `"}],"Id":"` + akia + `"}`
	raw, rep, err := ParseSCP([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("AKIA")) || len(rep.Dropped) != 2 {
		t.Fatalf("raw = %s dropped = %+v", raw, rep.Dropped)
	}
	// The whole Statement being a secret leaves nothing to apply: invalid, not silently absent.
	if _, _, err := ParseSCP([]byte(`{"Statement":"` + akia + `"}`)); !errors.Is(err, ErrInvalidPlan) || strings.Contains(err.Error(), "AKIA") {
		t.Fatalf("err = %v", err)
	}
}

func TestCloudFormationRefToManagedPolicyIsItsARN(t *testing.T) {
	tpl := `{"Resources":{
	 "Boundary":{"Type":"AWS::IAM::ManagedPolicy","Properties":{"ManagedPolicyName":"bd","Roles":["r"],"PolicyDocument":{"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}}},
	 "R":{"Type":"AWS::IAM::Role","Properties":{"RoleName":"r","PermissionsBoundary":{"Ref":"Boundary"}}}}}`
	g, _, err := ParseCloudFormationTemplate([]byte(tpl), CFNOptions{AccountID: "1"}, "cloudformation")
	if err != nil {
		t.Fatal(err)
	}
	var boundary, policyARN string
	for _, r := range g.Resources {
		switch r.Type {
		case "iam_role":
			boundary = r.PermissionsBoundary
		case "iam_policy":
			policyARN = r.ARN
		}
	}
	if boundary != "arn:aws:iam::1:policy/bd" || boundary != policyARN {
		t.Fatalf("boundary = %q, policy arn = %q", boundary, policyARN)
	}
}
