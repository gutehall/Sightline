package loader

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/gutehall/Sightline/internal/graph"
)

const cfnFixtures = "../../test/fixtures/cloudformation"

var cfnOpts = CFNOptions{AccountID: "111111111111", Region: "eu-north-1"}

func loadCFN(t *testing.T, name string) (*graph.Graph, *Report) {
	t.Helper()
	g, rep, err := LoadCloudFormationChangeSet(
		filepath.Join(cfnFixtures, name, "changeset.json"),
		filepath.Join(cfnFixtures, name, "template.json"), cfnOpts)
	if err != nil {
		t.Fatal(err)
	}
	return g, rep
}

func TestCloudFormationFixturesMatchGoldenGraphs(t *testing.T) {
	for _, name := range []string{"passing", "failing"} {
		t.Run(name, func(t *testing.T) {
			g, _ := loadCFN(t, name)
			path := filepath.Join(golden, "cfn-"+name+".graph.json")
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
		})
	}
}

// facts reduces a graph to what the engines read, independent of ids and addresses.
func facts(t *testing.T, g *graph.Graph) []string {
	t.Helper()
	var out []string
	list := func(v any) string {
		switch x := v.(type) {
		case string:
			return x
		case []any:
			var s []string
			for _, e := range x {
				s = append(s, fmt.Sprint(e))
			}
			return strings.Join(s, ",")
		}
		return ""
	}
	statements := func(doc json.RawMessage) []map[string]any {
		var d struct{ Statement any }
		if err := json.Unmarshal(doc, &d); err != nil {
			t.Fatal(err)
		}
		var sts []map[string]any
		switch s := d.Statement.(type) {
		case map[string]any:
			sts = append(sts, s)
		case []any:
			for _, e := range s {
				sts = append(sts, e.(map[string]any))
			}
		}
		return sts
	}
	for _, r := range g.Resources {
		switch r.Type {
		case graph.TypeS3Bucket:
			out = append(out, "bucket "+r.Name)
		case graph.TypeS3BucketPolicy:
			for _, s := range statements(r.Policy) {
				p, _ := s["Principal"].(map[string]any)
				out = append(out, fmt.Sprintf("bucket-policy %s %v %s %s %s", r.Bucket, s["Effect"], list(p["AWS"]), list(s["Action"]), list(s["Resource"])))
			}
		case graph.TypeIAMRole:
			out = append(out, "role "+r.Name+" "+r.ARN)
		case graph.TypeIAMPolicy:
			for _, s := range statements(r.Policy) {
				out = append(out, fmt.Sprintf("identity %s %v %s %s", r.Role, s["Effect"], list(s["Action"]), list(s["Resource"])))
			}
		case graph.TypeSubnet:
			out = append(out, fmt.Sprintf("subnet %s routed=%v", r.CIDRBlock, r.RouteTable != ""))
		case graph.TypeVPCGatewayEndpoint:
			out = append(out, "endpoint "+r.Service)
		case graph.TypeInternetGateway:
			out = append(out, "internet-gateway")
		case graph.TypeRoute:
			if r.TargetKind == graph.TargetGatewayEndpoint {
				out = append(out, "route endpoint")
			} else {
				out = append(out, "route "+r.Destination+" "+r.TargetKind)
			}
		}
	}
	out = append(out, fmt.Sprintf("skipped %d", len(g.Skipped)))
	sort.Strings(out)
	return out
}

func TestCloudFormationGivesTheSameFactsAsTerraform(t *testing.T) {
	for _, name := range []string{"passing", "failing"} {
		t.Run(name, func(t *testing.T) {
			tf, _, err := LoadTerraformPlan(filepath.Join(fixtures, name, "plan.json"))
			if err != nil {
				t.Fatal(err)
			}
			cf, _ := loadCFN(t, name)
			if a, b := facts(t, tf), facts(t, cf); !reflect.DeepEqual(a, b) {
				t.Fatalf("terraform facts:\n  %s\ncloudformation facts:\n  %s", strings.Join(a, "\n  "), strings.Join(b, "\n  "))
			}
		})
	}
}

func TestNewStackTemplateIsAllCreates(t *testing.T) {
	g, _, err := LoadCloudFormationTemplate(filepath.Join(cfnFixtures, "passing", "template.json"), cfnOpts)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range g.Resources {
		if r.Change != "create" {
			t.Fatalf("%s change = %q, want create", r.Address, r.Change)
		}
	}
	if g.Source.Kind != "cloudformation" {
		t.Fatalf("source = %q", g.Source.Kind)
	}
}

func TestChangeSetActions(t *testing.T) {
	tpl := `{"Resources":{
	 "A":{"Type":"AWS::EC2::RouteTable","Properties":{"VpcId":"vpc-1"}},
	 "B":{"Type":"AWS::EC2::RouteTable","Properties":{"VpcId":"vpc-1"}},
	 "C":{"Type":"AWS::EC2::RouteTable","Properties":{"VpcId":"vpc-1"}},
	 "D":{"Type":"AWS::EC2::RouteTable","Properties":{"VpcId":"vpc-1"}}}}`
	cs := `{"Changes":[
	 {"ResourceChange":{"Action":"Add","LogicalResourceId":"A"}},
	 {"ResourceChange":{"Action":"Modify","LogicalResourceId":"B"}},
	 {"ResourceChange":{"Action":"Remove","LogicalResourceId":"C"}}]}`
	g, _, err := ParseCloudFormationChangeSet([]byte(cs), []byte(tpl), CFNOptions{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, r := range g.Resources {
		got[r.Address] = r.Change
	}
	want := map[string]string{"A": "create", "B": "update", "D": "no-op"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("changes = %v, want %v (C is removed, so not a node)", got, want)
	}
}

func TestCloudFormationSkippedTypesAreNamed(t *testing.T) {
	g, _ := loadCFN(t, "passing")
	if len(g.Skipped) != 1 || g.Skipped[0].Type != "AWS::Logs::LogGroup" || g.Skipped[0].Address != "AppLogs" {
		t.Fatalf("skipped = %+v", g.Skipped)
	}
	for _, r := range g.Resources {
		if r.Address == "AppLogs" {
			t.Fatal("skipped resource became a node")
		}
	}
}

func TestCloudFormationInterfaceEndpointIsANodeAndOtherEndpointTypesAreSkipped(t *testing.T) {
	g, _, err := ParseCloudFormationTemplate([]byte(`{"Resources":{
	 "E":{"Type":"AWS::EC2::VPCEndpoint","Properties":{"VpcEndpointType":"Interface","VpcId":"vpc-1","ServiceName":"com.amazonaws.eu-north-1.s3",
	   "SubnetIds":["subnet-a"],"SecurityGroupIds":["sg-1"],"PrivateDnsEnabled":true}},
	 "F":{"Type":"AWS::EC2::VPCEndpoint","Properties":{"VpcEndpointType":"GatewayLoadBalancer"}}}}`), CFNOptions{}, "cloudformation")
	if err != nil {
		t.Fatal(err)
	}
	if len(g.Resources) != 1 || len(g.Skipped) != 1 || g.Skipped[0].Address != "F" {
		t.Fatalf("resources=%+v skipped=%+v", g.Resources, g.Skipped)
	}
	e := g.Resources[0]
	if e.Type != "vpc_interface_endpoint" || e.PrivateDNS == nil || !*e.PrivateDNS || e.SecurityGroups[0] != "sg-1" {
		t.Fatalf("%+v", e)
	}
}

func TestCloudFormationNotATemplateIsInvalid(t *testing.T) {
	good := `{"Resources":{}}`
	for name, tc := range map[string]struct{ cs, tpl string }{
		"template neither json nor yaml": {`{"Changes":[]}`, "Resources: [\n"},
		"template no resources":          {`{"Changes":[]}`, `{"AWSTemplateFormatVersion":"2010-09-09"}`},
		"change set not json":            {"nope", good},
		"change set no changes":          {`{"StackName":"x"}`, good},
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := ParseCloudFormationChangeSet([]byte(tc.cs), []byte(tc.tpl), CFNOptions{}); !errors.Is(err, ErrInvalidPlan) {
				t.Fatalf("err = %v, want ErrInvalidPlan", err)
			}
		})
	}
}

func TestCloudFormationDropsSecretsLikeTerraform(t *testing.T) {
	tpl := `{"Resources":{
	 "Bucket":{"Type":"AWS::S3::Bucket","Properties":{"BucketName":"b","Tags":[{"Key":"owner","Value":"` + akia + `"}]}},
	 "Sub":{"Type":"AWS::S3::Bucket","Properties":{"BucketName":{"Fn::Sub":"x-` + akia + `"}}}}}`
	g, rep, err := ParseCloudFormationTemplate([]byte(tpl), CFNOptions{}, "cloudformation")
	if err != nil {
		t.Fatal(err)
	}
	// A secret in a tag, and one that only appears after Fn::Sub resolves, are both dropped.
	if len(rep.Dropped) != 2 {
		t.Fatalf("dropped = %+v", rep.Dropped)
	}
	out, _ := json.Marshal(struct {
		G *graph.Graph
		R *Report
	}{g, rep})
	if bytes.Contains(out, []byte("AKIA")) {
		t.Fatalf("secret leaked: %s", out)
	}
}

func TestCloudFormationSecretInRequiredFieldIsInvalid(t *testing.T) {
	tpl := `{"Resources":{"P":{"Type":"AWS::S3::BucketPolicy","Properties":{"Bucket":"` + akia + `","PolicyDocument":{"Statement":[]}}}}}`
	_, _, err := ParseCloudFormationTemplate([]byte(tpl), CFNOptions{}, "cloudformation")
	if !errors.Is(err, ErrInvalidPlan) || !errors.Is(err, errSecretRequired) || strings.Contains(err.Error(), "AKIA") {
		t.Fatalf("err = %v", err)
	}
}

func TestIntrinsics(t *testing.T) {
	tpl := `{"Parameters":{"Env":{"Default":"prod"}},"Resources":{
	 "Bucket":{"Type":"AWS::S3::Bucket","Properties":{"BucketName":"data"}},
	 "P":{"Type":"AWS::S3::BucketPolicy","Properties":{"Bucket":{"Ref":"Bucket"},"PolicyDocument":{"Statement":[
	  {"Effect":"Allow","Principal":"*","Action":["s3:GetObject"],
	   "Resource":[{"Fn::Sub":["${Bucket.Arn}/${Env}/${!Literal}/${Part}",{"Part":"x"}]},{"Fn::If":["c","a","b"]},{"Fn::Sub":"arn:aws:s3:::${AWS::Region}-${AWS::AccountId}"}]}]}}}}}`
	g, _, err := ParseCloudFormationTemplate([]byte(tpl), CFNOptions{}, "cloudformation")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct{ Statement []struct{ Resource []string } }
	for _, r := range g.Resources {
		if r.Type == graph.TypeS3BucketPolicy {
			if r.Bucket != "data" {
				t.Fatalf("bucket = %q", r.Bucket)
			}
			if err := json.Unmarshal(r.Policy, &doc); err != nil {
				t.Fatal(err)
			}
		}
	}
	want := []string{"arn:aws:s3:::data/prod/${Literal}/x", "${unresolved:Fn::If}", "arn:aws:s3:::${AWS::Region}-${AWS::AccountId}"}
	if got := doc.Statement[0].Resource; !reflect.DeepEqual(got, want) {
		t.Fatalf("resources = %q, want %q", got, want)
	}
}

func TestIAMManagedPoliciesAndAttachments(t *testing.T) {
	tpl := `{"Resources":{
	 "R":{"Type":"AWS::IAM::Role","Properties":{"RoleName":"r","ManagedPolicyArns":["arn:aws:iam::aws:policy/ReadOnlyAccess"]}},
	 "UserOnly":{"Type":"AWS::IAM::Policy","Properties":{"PolicyName":"u","Users":["x"],"PolicyDocument":{"Statement":[]}}}}}`
	g, _, err := ParseCloudFormationTemplate([]byte(tpl), CFNOptions{AccountID: "1"}, "cloudformation")
	if err != nil {
		t.Fatal(err)
	}
	var att *graph.Resource
	for i, r := range g.Resources {
		if r.Type == graph.TypeIAMPolicyAttach {
			att = &g.Resources[i]
		}
	}
	if att == nil || att.Role != "r" || att.PolicyARN != "arn:aws:iam::aws:policy/ReadOnlyAccess" {
		t.Fatalf("attachment = %+v", att)
	}
	if len(g.Skipped) != 1 || g.Skipped[0].Address != "UserOnly" {
		t.Fatalf("skipped = %+v", g.Skipped)
	}
}

func TestTerraformRouteTableAssociationFoldsIntoSubnet(t *testing.T) {
	g, _, err := ParseTerraformPlan([]byte(`{"format_version":"1.2","resource_changes":[
	 {"address":"aws_subnet.s","type":"aws_subnet","change":{"actions":["create"],"after":{"id":"subnet-1","vpc_id":"v"}}},
	 {"address":"aws_route_table_association.a","type":"aws_route_table_association","change":{"actions":["create"],"after":{"subnet_id":"subnet-1","route_table_id":"rtb-1"}}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(g.Resources) != 1 || g.Resources[0].RouteTable != "rtb-1" || len(g.Skipped) != 0 {
		t.Fatalf("g = %+v", g)
	}
}

func TestEndpointRouteIsSynthesizedOnce(t *testing.T) {
	g, _, err := ParseTerraformPlan([]byte(`{"format_version":"1.2","resource_changes":[
	 {"address":"aws_vpc_endpoint.e","type":"aws_vpc_endpoint","change":{"actions":["create"],"after":{"id":"vpce-1","vpc_endpoint_type":"Gateway","service_name":"com.amazonaws.eu-north-1.s3","route_table_ids":["rtb-1","rtb-2"]}}},
	 {"address":"aws_route.r","type":"aws_route","change":{"actions":["create"],"after":{"route_table_id":"rtb-1","destination_prefix_list_id":"pl-1","vpc_endpoint_id":"vpce-1"}}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	routes := 0
	for _, r := range g.Resources {
		if r.Type == graph.TypeRoute {
			routes++
		}
	}
	if routes != 2 {
		t.Fatalf("routes = %d, want 2 (explicit rtb-1, synthesized rtb-2)", routes)
	}
}

func TestCloudFormationStandaloneManagedPolicyIntrinsicNamesAndBadSecretPolicy(t *testing.T) {
	tpl := `{"Parameters":{"Env":{"Default":"prod"}},"Resources":{
	  "ReadPolicy":{"Type":"AWS::IAM::ManagedPolicy","Properties":{
	    "ManagedPolicyName":{"Fn::Sub":"${Env}-read"},
	    "PolicyDocument":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}
	  }},
	  "AppRole":{"Type":"AWS::IAM::Role","Properties":{
	    "RoleName":{"Fn::Sub":"${Env}-app"},
	    "ManagedPolicyArns":[{"Ref":"ReadPolicy"}],
	    "PermissionsBoundary":{"Ref":"ReadPolicy"}
	  }},
	  "DataBucket":{"Type":"AWS::S3::Bucket","Properties":{"BucketName":{"Fn::Sub":"${Env}-data"}}},
	  "DataBucketPolicy":{"Type":"AWS::S3::BucketPolicy","Properties":{
	    "Bucket":{"Ref":"DataBucket"},
	    "PolicyDocument":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":{"Fn::GetAtt":["AppRole","Arn"]}},"Action":"s3:GetObject","Resource":{"Fn::Sub":"${DataBucket.Arn}/*"}}]}
	  }},
	  "DbSecret":{"Type":"AWS::SecretsManager::Secret","Properties":{"Name":{"Fn::Sub":"${Env}/db"}}},
	  "DbSecretPolicy":{"Type":"AWS::SecretsManager::ResourcePolicy","Properties":{
	    "SecretId":{"Ref":"DbSecret"},
	    "ResourcePolicy":"{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Deny\",\"Principal\":\"*\",\"Action\":\"*\",\"Resource\":\"*\"}]}"
	  }}
	}}`
	g, _, err := ParseCloudFormationTemplate([]byte(tpl), CFNOptions{AccountID: "111111111111", Region: "eu-north-1"}, "cloudformation")
	if err != nil {
		t.Fatal(err)
	}
	var mp, role, bucket, bpol, secret graph.Resource
	for _, r := range g.Resources {
		switch r.Type {
		case graph.TypeIAMPolicy:
			mp = r
		case graph.TypeIAMRole:
			role = r
		case graph.TypeS3Bucket:
			bucket = r
		case graph.TypeS3BucketPolicy:
			bpol = r
		case graph.TypeSecret:
			secret = r
		}
	}
	if mp.ARN != "arn:aws:iam::111111111111:policy/prod-read" || len(mp.Policy) == 0 {
		t.Fatalf("standalone managed policy missing: %+v", mp)
	}
	if role.Name != "prod-app" || role.PermissionsBoundary != mp.ARN {
		t.Fatalf("role = %+v", role)
	}
	if bucket.Name != "prod-data" || bpol.Bucket != "prod-data" {
		t.Fatalf("bucket=%+v bpol=%+v", bucket, bpol)
	}
	if secret.Name != "prod/db" || len(secret.Policy) == 0 {
		t.Fatalf("secret = %+v", secret)
	}

	// Malformed AWS::SecretsManager::ResourcePolicy returns ErrInvalidPlan rather than being silently dropped.
	bad := `{"Resources":{
	  "S":{"Type":"AWS::SecretsManager::Secret","Properties":{"Name":"db"}},
	  "SP":{"Type":"AWS::SecretsManager::ResourcePolicy","Properties":{"SecretId":{"Ref":"S"},"ResourcePolicy":"not-json"}}
	}}`
	if _, _, err := ParseCloudFormationTemplate([]byte(bad), CFNOptions{}, "cloudformation"); !errors.Is(err, ErrInvalidPlan) {
		t.Fatalf("expected ErrInvalidPlan for bad ResourcePolicy, got %v", err)
	}
}
