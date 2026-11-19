package loader

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/gutehall/Sightline/internal/graph"
)

const cdkFixtures = "../../test/fixtures/cdk"

func TestCDKFixtureMatchesGoldenGraph(t *testing.T) {
	g, _, err := LoadCDKSynth(filepath.Join(cdkFixtures, "passing"), CFNOptions{})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(golden, "cdk-passing.graph.json")
	if *update {
		b, _ := json.MarshalIndent(g, "", "  ")
		if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var want any
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	if got := normalize(t, g); !reflect.DeepEqual(got, want) {
		t.Fatalf("graph differs from %s; rerun with -update if intended", path)
	}
}

func TestCDKGivesTheSameFactsAsTheChangeSet(t *testing.T) {
	cdk, _, err := LoadCDKSynth(filepath.Join(cdkFixtures, "passing"), CFNOptions{})
	if err != nil {
		t.Fatal(err)
	}
	cfn, _ := loadCFN(t, "passing")
	if a, b := facts(t, cdk), facts(t, cfn); !reflect.DeepEqual(a, b) {
		t.Fatalf("cdk facts:\n  %s\nchange set facts:\n  %s", strings.Join(a, "\n  "), strings.Join(b, "\n  "))
	}
	if cdk.Source.Kind != "cdk" {
		t.Fatalf("source = %q", cdk.Source.Kind)
	}
}

func TestCDKMetadataIsNeitherNodeNorSkipped(t *testing.T) {
	g, _, err := LoadCDKSynth(filepath.Join(cdkFixtures, "passing"), CFNOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(g.Skipped) != 1 || g.Skipped[0].Type != "AWS::Logs::LogGroup" {
		t.Fatalf("skipped = %+v", g.Skipped)
	}
	for _, r := range g.Resources {
		if strings.Contains(r.Address, "CDKMetadata") {
			t.Fatal("metadata became a node")
		}
	}
}

func writeSynth(t *testing.T, manifest string, templates map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, body := range templates {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestCDKMultipleStacksDoNotCollide(t *testing.T) {
	tpl := `{"Resources":{"Table":{"Type":"AWS::EC2::RouteTable","Properties":{"VpcId":"vpc-1"}},
	  "Subnet":{"Type":"AWS::EC2::Subnet","Properties":{"VpcId":"vpc-1","CidrBlock":"10.0.0.0/24"}},
	  "Assoc":{"Type":"AWS::EC2::SubnetRouteTableAssociation","Properties":{"SubnetId":{"Ref":"Subnet"},"RouteTableId":{"Ref":"Table"}}}}}`
	dir := writeSynth(t, `{"artifacts":{
	  "A":{"type":"aws:cloudformation:stack","environment":"aws://unknown-account/unknown-region","properties":{"templateFile":"a.json"}},
	  "B":{"type":"aws:cloudformation:stack","properties":{"templateFile":"b.json"}}}}`,
		map[string]string{"a.json": tpl, "b.json": tpl})
	g, _, err := LoadCDKSynth(dir, CFNOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var addrs, rts []string
	for _, r := range g.Resources {
		addrs = append(addrs, r.Address)
		if r.Type == graph.TypeSubnet {
			rts = append(rts, r.RouteTable)
		}
	}
	if want := []string{"A/Subnet", "A/Table", "B/Subnet", "B/Table"}; !reflect.DeepEqual(addrs, want) {
		t.Fatalf("addresses = %v, want %v", addrs, want)
	}
	if want := []string{"A/Table", "B/Table"}; !reflect.DeepEqual(rts, want) {
		t.Fatalf("subnet route tables = %v, want %v", rts, want)
	}
}

func TestCDKEnvironmentFillsAccountUnlessOptionGiven(t *testing.T) {
	tpl := `{"Resources":{"R":{"Type":"AWS::IAM::Role","Properties":{"RoleName":"r"}}}}`
	dir := writeSynth(t, `{"artifacts":{"S":{"type":"aws:cloudformation:stack","environment":"aws://123456789012/eu-west-1","properties":{"templateFile":"s.json"}}}}`,
		map[string]string{"s.json": tpl})
	arn := func(o CFNOptions) string {
		g, _, err := LoadCDKSynth(dir, o)
		if err != nil {
			t.Fatal(err)
		}
		return g.Resources[0].ARN
	}
	if got := arn(CFNOptions{}); got != "arn:aws:iam::123456789012:role/r" {
		t.Fatalf("arn = %q", got)
	}
	if got := arn(CFNOptions{AccountID: "999999999999"}); got != "arn:aws:iam::999999999999:role/r" {
		t.Fatalf("arn = %q", got)
	}
}

func TestCDKInvalidSynthDirs(t *testing.T) {
	stack := func(file string) string {
		return `{"artifacts":{"S":{"type":"aws:cloudformation:stack","properties":{"templateFile":"` + file + `"}}}}`
	}
	for name, manifest := range map[string]string{
		"not json":             "nope",
		"no artifacts":         `{"version":"1"}`,
		"no stacks":            `{"artifacts":{"Tree":{"type":"cdk:tree"}}}`,
		"missing templateFile": `{"artifacts":{"S":{"type":"aws:cloudformation:stack","properties":{}}}}`,
		"template outside dir": stack("../outside.json"),
		"absolute template":    stack("/etc/passwd"),
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeSynth(t, manifest, nil)
			if _, _, err := LoadCDKSynth(dir, CFNOptions{}); !errors.Is(err, ErrInvalidPlan) {
				t.Fatalf("err = %v, want ErrInvalidPlan", err)
			}
		})
	}
	t.Run("template is not a template", func(t *testing.T) {
		dir := writeSynth(t, stack("s.json"), map[string]string{"s.json": "not a template"})
		if _, _, err := LoadCDKSynth(dir, CFNOptions{}); !errors.Is(err, ErrInvalidPlan) {
			t.Fatalf("err = %v, want ErrInvalidPlan", err)
		}
	})
	t.Run("no manifest", func(t *testing.T) {
		_, _, err := LoadCDKSynth(t.TempDir(), CFNOptions{})
		if err == nil || errors.Is(err, ErrInvalidPlan) {
			t.Fatalf("err = %v, want a plain file error", err)
		}
	})
}

func TestCDKDropsSecrets(t *testing.T) {
	dir := writeSynth(t, `{"artifacts":{"S":{"type":"aws:cloudformation:stack","properties":{"templateFile":"s.json"}}}}`,
		map[string]string{"s.json": `{"Resources":{"B":{"Type":"AWS::S3::Bucket","Properties":{"BucketName":"b","Tags":[{"Key":"k","Value":"` + akia + `"}]}}}}`})
	g, rep, err := LoadCDKSynth(dir, CFNOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Dropped) != 1 || rep.Dropped[0].Address != "S/B" {
		t.Fatalf("dropped = %+v", rep.Dropped)
	}
	out, _ := json.Marshal(g)
	if strings.Contains(string(out), "AKIA") {
		t.Fatalf("secret leaked: %s", out)
	}
}
