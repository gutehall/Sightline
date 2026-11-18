package graph

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/gutehall/Sightline/schemas"
)

// The Go types and the graph schema are one contract. Every node the Go types can write must
// validate, so a field added to one and not the other fails here.
func compile(t *testing.T) *jsonschema.Schema {
	t.Helper()
	c := jsonschema.NewCompiler()
	for _, name := range []string{"common.schema.json", "graph.schema.json"} {
		raw, err := schemas.FS.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		if err := c.AddResource("https://sightline.dev/schemas/"+name, doc); err != nil {
			t.Fatal(err)
		}
	}
	s, err := c.Compile("https://sightline.dev/schemas/graph.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func validate(t *testing.T, s *jsonschema.Schema, g Graph) error {
	t.Helper()
	b, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	return s.Validate(inst)
}

func TestEveryNodeTheGoTypesCanWriteValidatesAgainstTheSchema(t *testing.T) {
	s := compile(t)
	n, yes := 100, true
	p443 := 443
	policy := json.RawMessage(`{"Statement":[{"Effect":"Allow","Action":"kms:Decrypt","Resource":"*"}]}`)
	g := Graph{Version: Version, Source: Source{Kind: "terraform"}, Resources: []Resource{
		{Address: "a", Type: TypeS3Bucket, Name: "b", ARN: "arn:aws:s3:::b", Region: "eu-north-1"},
		{Address: "b", Type: TypeKMSKey, ID: "k", ARN: "arn:aws:kms:eu-north-1:1:key/k", Policy: policy},
		{Address: "c", Type: TypeSecret, Name: "s", ARN: "arn:aws:secretsmanager:eu-north-1:1:secret:s-AbCdEf", Policy: policy},
		{Address: "d", Type: TypeDynamoDBTable, Name: "t", ARN: "arn:aws:dynamodb:eu-north-1:1:table/t", Policy: policy},
		{Address: "e", Type: TypeNetworkACL, ID: "acl-1", VPCID: "vpc-1", Subnets: []string{"s-1"}, StatedDirections: []string{"ingress", "egress"},
			Entries: []ACLEntry{
				{RuleNumber: &n, Direction: "egress", Action: "allow", Protocol: "tcp", CIDRBlock: "0.0.0.0/0", FromPort: &p443, ToPort: &p443},
				{Direction: "ingress", Partial: true},
			}},
		{Address: "f", Type: TypeVPCInterfaceEndpoint, ID: "vpce", VPCID: "v", Service: "com.amazonaws.eu-north-1.s3", Subnets: []string{"s"}, SecurityGroups: []string{"sg"}, PrivateDNS: &yes},
		{Address: "g", Type: TypeTransitGateway, ID: "tgw", DefaultAssociation: &yes},
		{Address: "h", Type: TypeTransitGatewayAttachment, ID: "att", TransitGateway: "tgw", VPCID: "v", Subnets: []string{"s"}, RouteTable: "rt"},
		{Address: "i", Type: TypeTransitGatewayRouteTable, ID: "rt", TransitGateway: "tgw"},
		{Address: "j", Type: TypeTransitGatewayRoute, RouteTable: "rt", Destination: "0.0.0.0/0", Attachment: "att", Blackhole: true},
	}}
	if err := validate(t, s, g); err != nil {
		t.Fatal(err)
	}
}

func TestTheSchemaRejectsWhatItShould(t *testing.T) {
	s := compile(t)
	bad := Graph{Version: Version, Source: Source{Kind: "terraform"}, Resources: []Resource{{Address: "x", Type: "kms_key", Name: "AKIA" + "IOSFODNN7EXAMPLE"}}}
	if validate(t, s, bad) == nil {
		t.Fatal("a secret-shaped name validated")
	}
	bad.Resources = []Resource{{Address: "x", Type: "lambda_function"}}
	if validate(t, s, bad) == nil {
		t.Fatal("an unsupported type validated")
	}
	bad.Resources = []Resource{{Address: "x", Type: TypeNetworkACL, Entries: []ACLEntry{{Direction: "sideways"}}}}
	if validate(t, s, bad) == nil {
		t.Fatal("a bad ACL direction validated")
	}
}
