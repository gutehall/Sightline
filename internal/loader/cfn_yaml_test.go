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

func TestYAMLTemplateMatchesTheJSONTemplate(t *testing.T) {
	opts := CFNOptions{AccountID: "111111111111", Region: "eu-north-1"}
	js := []byte(`{"Resources":{
		"Bucket":{"Type":"AWS::S3::Bucket","Properties":{"BucketName":"data"}},
		"App":{"Type":"AWS::IAM::Role","Properties":{"RoleName":"app","Policies":[{"PolicyName":"read","PolicyDocument":{
			"Version":"2012-10-17",
			"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":[
				{"Fn::Sub":"arn:aws:s3:::${Bucket}/*"},
				{"Fn::Join":["",["arn:aws:s3:::",{"Ref":"Bucket"},"/index/*"]]},
				{"Fn::GetAtt":["Bucket","Arn"]}
			]}]
		}}]}}}}`)
	yml := []byte(`
# authored template
Resources:
  Bucket:
    Type: AWS::S3::Bucket
    Properties:
      BucketName: data
  App:
    Type: AWS::IAM::Role
    Properties:
      RoleName: app
      Policies:
        - PolicyName: read
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource:
                  - !Sub "arn:aws:s3:::${Bucket}/*"
                  - !Join
                    - ""
                    - - "arn:aws:s3:::"
                      - !Ref Bucket
                      - "/index/*"
                  - !GetAtt Bucket.Arn
`)
	jg, _, err := ParseCloudFormationTemplate(js, opts, "cloudformation")
	if err != nil {
		t.Fatal(err)
	}
	yg, _, err := ParseCloudFormationTemplate(yml, opts, "cloudformation")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(jg, yg) {
		t.Fatalf("YAML template graph differs from the JSON template\njson: %#v\nyaml: %#v", jg, yg)
	}

	cs := []byte(`{"Changes":[
		{"ResourceChange":{"Action":"Add","LogicalResourceId":"Bucket"}},
		{"ResourceChange":{"Action":"Add","LogicalResourceId":"App"}}
	]}`)
	cg, _, err := ParseCloudFormationChangeSet(cs, yml, opts)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(jg, cg) {
		t.Fatalf("change set with a YAML template differs\njson: %#v\nyaml: %#v", jg, cg)
	}
}

func TestYAMLScalarsKeepJSONTypes(t *testing.T) {
	got, err := templateJSON([]byte("A: 443\nB: true\nC: \"0443\"\nD: null\nE: yes\nF: 1.5\nG: 1 # port\n"))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(got, &m); err != nil {
		t.Fatal(err)
	}
	if m["A"] != float64(443) || m["B"] != true || m["C"] != "0443" || m["D"] != nil || m["E"] != "yes" || m["F"] != 1.5 || m["G"] != float64(1) {
		t.Fatalf("%#v", m)
	}
}

func TestYAMLMergeKeyFillsTheTemplate(t *testing.T) {
	yml := []byte(`
Defaults: &defaults
  Type: AWS::S3::Bucket
  Properties:
    BucketName: other
Resources:
  Bucket:
    <<: *defaults
    Properties:
      BucketName: data
`)
	g, _, err := ParseCloudFormationTemplate(yml, CFNOptions{}, "cloudformation")
	if err != nil {
		t.Fatal(err)
	}
	if len(g.Resources) != 1 || g.Resources[0].Type != graph.TypeS3Bucket || g.Resources[0].Name != "data" {
		t.Fatalf("%#v", g.Resources)
	}
}

func TestYAMLTemplateRejectsWhatItCannotRead(t *testing.T) {
	for name, body := range map[string]string{
		"unknown tag":     "Resources:\n  B:\n    Type: AWS::S3::Bucket\n    Properties:\n      BucketName: !Nope " + akia + "\n",
		"two documents":   "Resources: {}\n---\nResources: {}\n",
		"alias cycle":     "Resources: &a\n  B: *a\n",
		"merge not a map": "Resources:\n  B:\n    <<: hello\n    Type: AWS::S3::Bucket\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := ParseCloudFormationTemplate([]byte(body), CFNOptions{}, "cloudformation")
			if !errors.Is(err, ErrInvalidPlan) {
				t.Fatalf("err = %v, want ErrInvalidPlan", err)
			}
			if strings.Contains(err.Error(), akia) || strings.Contains(err.Error(), "AKIA") {
				t.Fatalf("error carries a secret-shaped value: %v", err)
			}
		})
	}
}

func TestCDKSynthAcceptsAYAMLTemplate(t *testing.T) {
	dir := t.TempDir()
	manifest := `{"artifacts":{"S":{"type":"aws:cloudformation:stack","environment":"aws://111111111111/eu-north-1","properties":{"templateFile":"S.template.yml"}}}}`
	tpl := "Resources:\n  Bucket:\n    Type: AWS::S3::Bucket\n    Properties:\n      BucketName: data\n"
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "S.template.yml"), []byte(tpl), 0o644); err != nil {
		t.Fatal(err)
	}
	g, _, err := LoadCDKSynth(dir, CFNOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(g.Resources) != 1 || g.Resources[0].Type != graph.TypeS3Bucket || g.Resources[0].Name != "data" {
		t.Fatalf("%#v", g.Resources)
	}
}
