package awsapi

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/kms"

	"github.com/gutehall/Sightline/internal/graph"
	"github.com/gutehall/Sightline/internal/live"
	"github.com/gutehall/Sightline/live/internal/fakeaws"
)

// isolate keeps the tests off the real environment: no profile, no instance metadata, no credentials.
func isolate(t *testing.T) {
	t.Helper()
	for _, k := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE", "AWS_REGION", "AWS_DEFAULT_REGION", "AWS_ENDPOINT_URL"} {
		t.Setenv(k, "")
	}
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(t.TempDir(), "none"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(t.TempDir(), "none"))
}

func newAPI(t *testing.T, srv *fakeaws.Server) live.API {
	t.Helper()
	isolate(t)
	api, err := NewWithOptions(context.Background(), Options{
		Region: "eu-north-1", Endpoint: srv.URL,
		Creds: credentials.NewStaticCredentialsProvider("AKIDEXAMPLEFAKE", "secret", ""),
	})
	if err != nil {
		t.Fatal(err)
	}
	return api
}

func TestManagedPolicyIsReadWithGetPolicyAndGetPolicyVersion(t *testing.T) {
	srv := fakeaws.New()
	defer srv.Close()
	raw, err := newAPI(t, srv).ManagedPolicy(context.Background(), fakeaws.Managed)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"Sid":"ReadAll"`) || !strings.HasPrefix(string(raw), "{") {
		t.Fatalf("the document was not URL-decoded: %s", raw)
	}
	if got := srv.Actions(); !reflect.DeepEqual(got, []string{"GetPolicy", "GetPolicyVersion"}) {
		t.Fatalf("actions = %v", got)
	}
}

func TestRouteTableFallsBackToTheMainRouteTableAndMapsTargets(t *testing.T) {
	srv := fakeaws.New()
	defer srv.Close()
	rt, err := newAPI(t, srv).RouteTableFor(context.Background(), "subnet-0123456789abcdef0", fakeaws.VPC)
	if err != nil {
		t.Fatal(err)
	}
	if rt.ID != fakeaws.RTB || rt.VPCID != fakeaws.VPC {
		t.Fatalf("%+v", rt)
	}
	want := []live.Route{
		{Destination: "pl-6ea54007", TargetKind: graph.TargetGatewayEndpoint, Target: fakeaws.VPCE},
		{Destination: "10.0.0.0/16", TargetKind: graph.TargetLocal, Target: "local"},
		{Destination: "192.168.0.0/16", TargetKind: graph.TargetOther, Target: "pcx-0123456789abcdef0"},
		{Destination: "0.0.0.0/0", TargetKind: graph.TargetNATGateway, Target: fakeaws.NAT},
	}
	if !reflect.DeepEqual(rt.Routes, want) {
		t.Fatalf("routes = %+v\nwant %+v", rt.Routes, want)
	}
	// The subnet had no explicit association, so the second call asked for the main route table.
	if got := srv.Actions(); !reflect.DeepEqual(got, []string{"DescribeRouteTables", "DescribeRouteTables"}) {
		t.Fatalf("actions = %v", got)
	}
}

func TestTheOtherDescribeCalls(t *testing.T) {
	srv := fakeaws.New()
	defer srv.Close()
	api := newAPI(t, srv)
	ctx := context.Background()
	if s, err := api.Subnet(ctx, fakeaws.Subnet); err != nil || s != (live.SubnetInfo{ID: fakeaws.Subnet, VPCID: fakeaws.VPC, CIDR: "10.0.0.0/24", AZ: "eu-north-1a"}) {
		t.Fatalf("%+v %v", s, err)
	}
	if g, err := api.InternetGateway(ctx, fakeaws.IGW); err != nil || g != (live.IGWInfo{ID: fakeaws.IGW, VPCID: fakeaws.VPC}) {
		t.Fatalf("%+v %v", g, err)
	}
	if n, err := api.NATGateway(ctx, fakeaws.NAT); err != nil || n != (live.NATInfo{ID: fakeaws.NAT, SubnetID: fakeaws.Subnet}) {
		t.Fatalf("%+v %v", n, err)
	}
	e, err := api.VPCEndpoint(ctx, fakeaws.VPCE)
	if err != nil || e.Type != "Gateway" || e.Service != "com.amazonaws.eu-north-1.s3" || !reflect.DeepEqual(e.RouteTables, []string{fakeaws.RTB}) {
		t.Fatalf("%+v %v", e, err)
	}
}

func TestEveryCallThatReachedTheServerIsAllowedAndOnlyReads(t *testing.T) {
	srv := fakeaws.New()
	defer srv.Close()
	api := newAPI(t, srv)
	ctx := context.Background()
	_, _ = api.ManagedPolicy(ctx, fakeaws.Managed)
	_, _ = api.RouteTableFor(ctx, "", fakeaws.VPC)
	_, _ = api.Subnet(ctx, fakeaws.Subnet)
	_, _ = api.InternetGateway(ctx, fakeaws.IGW)
	_, _ = api.NATGateway(ctx, fakeaws.NAT)
	_, _ = api.VPCEndpoint(ctx, fakeaws.VPCE)
	_, _ = api.NetworkACLFor(ctx, fakeaws.Subnet)
	_, _ = api.PrefixList(ctx, fakeaws.Prefix)
	_, _ = api.SecurityGroup(ctx, fakeaws.SG)
	_, _ = api.KeyPolicy(ctx, fakeaws.Key)
	for _, a := range srv.Actions() {
		if !AllowedOperations[a] || !(strings.HasPrefix(a, "Get") || strings.HasPrefix(a, "Describe")) {
			t.Fatalf("a call that is not a get or a describe reached the server: %s", a)
		}
	}
	if len(srv.Actions()) != 11 {
		t.Fatalf("actions = %v", srv.Actions())
	}
}

func TestAWriteCallIsRefusedBeforeItIsSent(t *testing.T) {
	srv := fakeaws.New()
	defer srv.Close()
	api := newAPI(t, srv).(*client)
	ctx := context.Background()
	writes := map[string]error{
		"DeleteRouteTable": func() error {
			_, err := api.ec2.DeleteRouteTable(ctx, &ec2.DeleteRouteTableInput{RouteTableId: aws.String("rtb-0123456789abcdef0")})
			return err
		}(),
		"CreateRoute": func() error {
			_, err := api.ec2.CreateRoute(ctx, &ec2.CreateRouteInput{RouteTableId: aws.String("rtb-0123456789abcdef0")})
			return err
		}(),
		"RunInstances": func() error {
			_, err := api.ec2.RunInstances(ctx, &ec2.RunInstancesInput{MaxCount: aws.Int32(1), MinCount: aws.Int32(1)})
			return err
		}(),
		"DeletePolicy": func() error {
			_, err := api.iam.DeletePolicy(ctx, &iam.DeletePolicyInput{PolicyArn: aws.String(fakeaws.Managed)})
			return err
		}(),
		"AttachRolePolicy": func() error {
			_, err := api.iam.AttachRolePolicy(ctx, &iam.AttachRolePolicyInput{RoleName: aws.String("r"), PolicyArn: aws.String(fakeaws.Managed)})
			return err
		}(),
		"CreateAccessKey":   func() error { _, err := api.iam.CreateAccessKey(ctx, &iam.CreateAccessKeyInput{}); return err }(),
		"DescribeInstances": func() error { _, err := api.ec2.DescribeInstances(ctx, &ec2.DescribeInstancesInput{}); return err }(),
		"ListUsers":         func() error { _, err := api.iam.ListUsers(ctx, &iam.ListUsersInput{}); return err }(),
		"ScheduleKeyDeletion": func() error {
			_, err := api.kms.ScheduleKeyDeletion(ctx, &kms.ScheduleKeyDeletionInput{KeyId: aws.String(fakeaws.Key)})
			return err
		}(),
		"PutKeyPolicy": func() error {
			_, err := api.kms.PutKeyPolicy(ctx, &kms.PutKeyPolicyInput{KeyId: aws.String(fakeaws.Key), Policy: aws.String("{}")})
			return err
		}(),
		"Decrypt": func() error { _, err := api.kms.Decrypt(ctx, &kms.DecryptInput{}); return err }(),
		"AuthorizeSecurityGroupIngress": func() error {
			_, err := api.ec2.AuthorizeSecurityGroupIngress(ctx, &ec2.AuthorizeSecurityGroupIngressInput{GroupId: aws.String(fakeaws.SG)})
			return err
		}(),
		"ModifyManagedPrefixList": func() error {
			_, err := api.ec2.ModifyManagedPrefixList(ctx, &ec2.ModifyManagedPrefixListInput{PrefixListId: aws.String(fakeaws.Prefix)})
			return err
		}(),
		"ReplaceNetworkAclEntry": func() error {
			_, err := api.ec2.ReplaceNetworkAclEntry(ctx, &ec2.ReplaceNetworkAclEntryInput{NetworkAclId: aws.String(fakeaws.ACL)})
			return err
		}(),
		"GetAccountAuthorizationDetails": func() error {
			_, err := api.iam.GetAccountAuthorizationDetails(ctx, &iam.GetAccountAuthorizationDetailsInput{})
			return err
		}(),
	}
	for name, err := range writes {
		if err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Errorf("%s was not refused: %v", name, err)
		}
	}
	if got := srv.Actions(); len(got) != 0 {
		t.Fatalf("a refused call was sent anyway: %v", got)
	}
}

func TestTheAllowedOperationsAreExactlyTheElevenReads(t *testing.T) {
	want := []string{"DescribeInternetGateways", "DescribeNatGateways", "DescribeNetworkAcls", "DescribeRouteTables", "DescribeSecurityGroupRules", "DescribeSubnets", "DescribeVpcEndpoints", "GetKeyPolicy", "GetManagedPrefixListEntries", "GetPolicy", "GetPolicyVersion"}
	var got []string
	for op := range AllowedOperations {
		got = append(got, op)
	}
	// sorted compare
	for i := range got {
		for j := i + 1; j < len(got); j++ {
			if got[j] < got[i] {
				got[i], got[j] = got[j], got[i]
			}
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("allowed = %v, want %v. A new operation must be a get or a describe, and this list updated on purpose", got, want)
	}
}

// The source itself calls only the allowed SDK operations. A write call added to the adapter fails here
// even before the runtime guard would refuse it.
func TestTheAdapterSourceCallsOnlyAllowedOperations(t *testing.T) {
	src, err := os.ReadFile("awsapi.go")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`c\.(?:iam|ec2|kms)\.([A-Za-z]+)\(`)
	seen := map[string]bool{}
	for _, m := range re.FindAllStringSubmatch(string(src), -1) {
		seen[m[1]] = true
		if !AllowedOperations[m[1]] {
			t.Errorf("the adapter calls %s, which is not an allowed operation", m[1])
		}
	}
	if len(seen) != len(AllowedOperations) {
		t.Errorf("the adapter calls %d operations, %d are allowed", len(seen), len(AllowedOperations))
	}
}

func TestDeniedAndMissingAreClassifiedWithoutTheServicesMessage(t *testing.T) {
	srv := fakeaws.New()
	defer srv.Close()
	api := newAPI(t, srv)
	ctx := context.Background()

	srv.Deny = true
	for name, call := range map[string]func() error{
		"iam": func() error { _, err := api.ManagedPolicy(ctx, fakeaws.Managed); return err },
		"ec2": func() error { _, err := api.RouteTableFor(ctx, "", fakeaws.VPC); return err },
	} {
		err := call()
		if !errors.Is(err, live.ErrDenied) {
			t.Errorf("%s: err = %v, want denied", name, err)
		}
		if err != nil && strings.Contains(err.Error(), "AKIA") {
			t.Errorf("%s: the service's message reached the error: %v", name, err)
		}
	}
	srv.Deny = false
	if _, err := api.ManagedPolicy(ctx, "arn:aws:iam::aws:policy/Nope"); !errors.Is(err, live.ErrNotFound) {
		t.Errorf("err = %v, want not found", err)
	}
	if got := live.Reason(classify(errors.New("failed to retrieve credentials: x"))); got != "no credentials" {
		t.Errorf("reason = %q", got)
	}
}

func TestNoCredentialsAndNoRegionAreNamedBeforeAnyCall(t *testing.T) {
	isolate(t)
	if _, err := NewWithOptions(context.Background(), Options{Region: "eu-north-1"}); !errors.Is(err, live.ErrNoCredentials) {
		t.Fatalf("no credentials: err = %v", err)
	}
	if _, err := NewWithOptions(context.Background(), Options{Creds: credentials.NewStaticCredentialsProvider("A", "B", "")}); !errors.Is(err, live.ErrNoRegion) {
		t.Fatalf("no region: err = %v", err)
	}
	failing := aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return aws.Credentials{}, errors.New("boom") })
	if _, err := NewWithOptions(context.Background(), Options{Region: "eu-north-1", Creds: failing}); !errors.Is(err, live.ErrNoCredentials) {
		t.Fatalf("a credential provider that fails: err = %v", err)
	}
}

func TestEnrichThroughTheRealAdapterResolvesAManagedPolicyAndAPath(t *testing.T) {
	srv := fakeaws.New()
	defer srv.Close()
	g := &graph.Graph{Version: 1, Resources: []graph.Resource{
		{Address: "aws_iam_role_policy_attachment.a", Type: graph.TypeIAMPolicyAttach, Role: "r", PolicyARN: fakeaws.Managed},
		{Address: "aws_subnet.app", Type: graph.TypeSubnet, VPCID: fakeaws.VPC, CIDRBlock: "10.0.1.0/24", Change: "create"},
	}}
	rep := live.Enrich(context.Background(), g, newAPI(t, srv))
	if len(rep.Gaps) != 0 {
		t.Fatalf("gaps: %+v", rep.Gaps)
	}
	for _, a := range srv.Actions() {
		if !AllowedOperations[a] {
			t.Fatalf("%s", a)
		}
	}
	var gotPolicy, gotEndpoint bool
	for _, r := range g.Resources {
		gotPolicy = gotPolicy || (r.Type == graph.TypeIAMPolicy && r.ARN == fakeaws.Managed)
		gotEndpoint = gotEndpoint || (r.Type == graph.TypeVPCGatewayEndpoint && r.ID == fakeaws.VPCE)
	}
	if !gotPolicy || !gotEndpoint {
		t.Fatalf("policy %v endpoint %v", gotPolicy, gotEndpoint)
	}
}

func TestNetworkACLsPrefixListsSecurityGroupsAndKeyPoliciesAreReadAndMapped(t *testing.T) {
	srv := fakeaws.New()
	defer srv.Close()
	api := newAPI(t, srv)
	ctx := context.Background()

	acl, err := api.NetworkACLFor(ctx, fakeaws.Subnet)
	if err != nil || acl.ID != fakeaws.ACL || acl.VPCID != fakeaws.VPC || !reflect.DeepEqual(acl.Subnets, []string{fakeaws.Subnet}) || len(acl.Entries) != 4 {
		t.Fatalf("%+v %v", acl, err)
	}
	e := acl.Entries[0]
	if e.Direction != "egress" || e.Action != "allow" || e.Protocol != "tcp" || e.CIDRBlock != "0.0.0.0/0" || *e.RuleNumber != 100 || *e.FromPort != 443 || *e.ToPort != 443 || e.Partial {
		t.Fatalf("entry = %+v", e)
	}
	if last := acl.Entries[3]; last.Direction != "ingress" || last.Action != "deny" || last.Protocol != "-1" || *last.RuleNumber != 32767 || last.FromPort != nil {
		t.Fatalf("the implicit deny entry = %+v", last)
	}

	pl, err := api.PrefixList(ctx, fakeaws.Prefix)
	if err != nil || !reflect.DeepEqual(pl, live.PrefixListInfo{ID: fakeaws.Prefix, CIDRs: []string{"10.1.0.0/16", "10.2.0.0/16"}}) {
		t.Fatalf("%+v %v", pl, err)
	}
	if _, err := api.PrefixList(ctx, "pl-0000000000000000"); !errors.Is(err, live.ErrNotFound) {
		t.Fatalf("err = %v", err)
	}

	sg, err := api.SecurityGroup(ctx, fakeaws.SG)
	if err != nil || sg.ID != fakeaws.SG || len(sg.Rules) != 3 {
		t.Fatalf("%+v %v", sg, err)
	}
	if r := sg.Rules[0]; r.Direction != "ingress" || r.Protocol != "tcp" || *r.FromPort != 443 || !reflect.DeepEqual(r.CIDRBlocks, []string{"10.0.0.0/16"}) {
		t.Fatalf("rule 0 = %+v", r)
	}
	if r := sg.Rules[1]; !reflect.DeepEqual(r.PrefixLists, []string{fakeaws.Prefix}) {
		t.Fatalf("rule 1 = %+v", r)
	}
	if r := sg.Rules[2]; r.Direction != "egress" || r.Protocol != "-1" || r.FromPort != nil || r.ToPort != nil {
		t.Fatalf("rule 2 = %+v", r)
	}

	doc, err := api.KeyPolicy(ctx, fakeaws.Key)
	if err != nil || !strings.Contains(string(doc), `"Sid":"Root"`) || !strings.HasPrefix(string(doc), "{") {
		t.Fatalf("%s %v", doc, err)
	}
	if _, err := api.KeyPolicy(ctx, "ffffffff-ffff-ffff-ffff-ffffffffffff"); !errors.Is(err, live.ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
	for _, a := range srv.Actions() {
		if !AllowedOperations[a] {
			t.Fatalf("a call outside the allow list reached the server: %s", a)
		}
	}
}

func TestADeniedCallForTheNewReadsIsClassifiedWithoutTheServicesMessage(t *testing.T) {
	srv := fakeaws.New()
	defer srv.Close()
	srv.Deny = true
	api := newAPI(t, srv)
	ctx := context.Background()
	errs := map[string]error{}
	_, errs["acl"] = api.NetworkACLFor(ctx, fakeaws.Subnet)
	_, errs["prefix list"] = api.PrefixList(ctx, fakeaws.Prefix)
	_, errs["security group"] = api.SecurityGroup(ctx, fakeaws.SG)
	_, errs["key policy"] = api.KeyPolicy(ctx, fakeaws.Key)
	for name, err := range errs {
		if !errors.Is(err, live.ErrDenied) || strings.Contains(err.Error(), "AKIA") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestRouteTableByIDAndBlackholeSkipping(t *testing.T) {
	srv := fakeaws.New()
	defer srv.Close()
	api := newAPI(t, srv)
	rt, err := api.RouteTableByID(context.Background(), fakeaws.RTB)
	if err != nil || rt.ID != fakeaws.RTB || len(rt.Routes) == 0 {
		t.Fatalf("RouteTableByID = %+v, err = %v", rt, err)
	}
	// Blackhole routes are skipped; additional unmodeled target IDs are preserved.
	mapped := routeTable(ec2types.RouteTable{
		RouteTableId: aws.String("rtb-1"),
		VpcId:        aws.String("vpc-1"),
		Routes: []ec2types.Route{
			{DestinationCidrBlock: aws.String("0.0.0.0/0"), NatGatewayId: aws.String("nat-dead"), State: ec2types.RouteStateBlackhole},
			{DestinationIpv6CidrBlock: aws.String("::/0"), EgressOnlyInternetGatewayId: aws.String("eigw-1"), State: ec2types.RouteStateActive},
			{DestinationCidrBlock: aws.String("10.1.0.0/16"), CoreNetworkArn: aws.String("arn:aws:networkmanager::111111111111:core-network/core-network-1"), State: ec2types.RouteStateActive},
		},
	})
	if len(mapped.Routes) != 2 {
		t.Fatalf("expected blackhole skipped, got %+v", mapped.Routes)
	}
	if mapped.Routes[0].Target != "eigw-1" || mapped.Routes[1].Target != "arn:aws:networkmanager::111111111111:core-network/core-network-1" {
		t.Fatalf("targets = %+v", mapped.Routes)
	}
}
