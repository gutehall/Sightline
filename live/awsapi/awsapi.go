// Package awsapi is the only place Sightline calls AWS. It implements live.API with the AWS SDK for Go.
//
// Every request goes through a guard that allows eleven read operations and refuses everything else,
// by operation name, before anything is sent. There is no code path that writes: the live.API
// interface has no write method, and the guard would refuse one if it did.
package awsapi

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/smithy-go"
	"github.com/aws/smithy-go/middleware"

	"github.com/gutehall/Sightline/internal/graph"
	"github.com/gutehall/Sightline/internal/live"
)

// AllowedOperations are the AWS operations the live read may call. All are get or describe.
var AllowedOperations = map[string]bool{
	"GetPolicy":                true,
	"GetPolicyVersion":         true,
	"DescribeRouteTables":      true,
	"DescribeSubnets":          true,
	"DescribeInternetGateways": true,
	"DescribeNatGateways":      true,
	"DescribeVpcEndpoints":     true,

	// Network ACLs, prefix lists, security groups, and KMS key policies.
	"DescribeNetworkAcls":         true,
	"GetManagedPrefixListEntries": true,
	"DescribeSecurityGroupRules":  true,
	"GetKeyPolicy":                true,
}

// ReadOnly is a middleware that refuses any operation not in AllowedOperations, before it is sent.
func ReadOnly() func(*middleware.Stack) error {
	return func(stack *middleware.Stack) error {
		return stack.Initialize.Add(middleware.InitializeMiddlewareFunc("SightlineReadOnly",
			func(ctx context.Context, in middleware.InitializeInput, next middleware.InitializeHandler) (middleware.InitializeOutput, middleware.Metadata, error) {
				if op := middleware.GetOperationName(ctx); !AllowedOperations[op] {
					return middleware.InitializeOutput{}, middleware.Metadata{}, fmt.Errorf("sightline: refusing %q: the live read allows only read operations", op)
				}
				return next.HandleInitialize(ctx, in)
			}), middleware.Before)
	}
}

// Options configure New. They exist so tests can point the clients at a local server.
type Options struct {
	Region   string
	Endpoint string // a base endpoint for both services; empty for AWS
	Creds    aws.CredentialsProvider
}

type client struct {
	iam *iam.Client
	ec2 *ec2.Client
	kms *kms.Client
}

// New builds the API from the default AWS credential chain. It fails, naming the gap, if there are no
// credentials or no region, so the review can leave the hops unknown instead of failing on every call.
func New(ctx context.Context, region string) (live.API, error) {
	return NewWithOptions(ctx, Options{Region: region})
}

// NewWithOptions is New with options.
func NewWithOptions(ctx context.Context, o Options) (live.API, error) {
	var opts []func(*config.LoadOptions) error
	if o.Region != "" {
		opts = append(opts, config.WithRegion(o.Region))
	}
	if o.Creds != nil {
		opts = append(opts, config.WithCredentialsProvider(o.Creds))
	}
	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", live.ErrNoCredentials, err)
	}
	if cfg.Region == "" {
		return nil, live.ErrNoRegion
	}
	if cfg.Credentials == nil {
		return nil, live.ErrNoCredentials
	}
	if _, err := cfg.Credentials.Retrieve(ctx); err != nil {
		return nil, live.ErrNoCredentials
	}
	withGuard := func(opts *[]func(*middleware.Stack) error) { *opts = append(*opts, ReadOnly()) }
	return &client{
		iam: iam.NewFromConfig(cfg, func(io *iam.Options) {
			withGuard(&io.APIOptions)
			if o.Endpoint != "" {
				io.BaseEndpoint = aws.String(o.Endpoint)
			}
		}),
		ec2: ec2.NewFromConfig(cfg, func(eo *ec2.Options) {
			withGuard(&eo.APIOptions)
			if o.Endpoint != "" {
				eo.BaseEndpoint = aws.String(o.Endpoint)
			}
		}),
		kms: kms.NewFromConfig(cfg, func(ko *kms.Options) {
			withGuard(&ko.APIOptions)
			if o.Endpoint != "" {
				ko.BaseEndpoint = aws.String(o.Endpoint)
			}
		}),
	}, nil
}

// classify turns an SDK error into one of the live errors, keeping nothing of the service's message.
func classify(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return err
	}
	var api smithy.APIError
	if errors.As(err, &api) {
		code := api.ErrorCode()
		switch {
		case code == "AccessDenied" || code == "AccessDeniedException" || code == "UnauthorizedOperation" || code == "AuthFailure" || code == "UnauthorizedAccess":
			return live.ErrDenied
		case code == "NoSuchEntity" || code == "NotFoundException" || strings.HasSuffix(code, ".NotFound") || code == "InvalidParameterValue":
			return live.ErrNotFound
		case code == "InvalidClientTokenId" || code == "ExpiredToken" || code == "SignatureDoesNotMatch" || code == "MissingAuthenticationToken":
			return live.ErrNoCredentials
		}
		return errors.New("request failed")
	}
	if strings.Contains(err.Error(), "failed to retrieve credentials") {
		return live.ErrNoCredentials
	}
	return errors.New("request failed")
}

func (c *client) ManagedPolicy(ctx context.Context, arn string) (graph.RawPolicy, error) {
	p, err := c.iam.GetPolicy(ctx, &iam.GetPolicyInput{PolicyArn: aws.String(arn)})
	if err != nil {
		return nil, classify(err)
	}
	if p.Policy == nil || p.Policy.DefaultVersionId == nil {
		return nil, live.ErrNotFound
	}
	v, err := c.iam.GetPolicyVersion(ctx, &iam.GetPolicyVersionInput{PolicyArn: aws.String(arn), VersionId: p.Policy.DefaultVersionId})
	if err != nil {
		return nil, classify(err)
	}
	if v.PolicyVersion == nil || v.PolicyVersion.Document == nil {
		return nil, live.ErrNotFound
	}
	// IAM returns the document URL-encoded.
	doc, err := url.QueryUnescape(*v.PolicyVersion.Document)
	if err != nil {
		return nil, errors.New("request failed")
	}
	return graph.RawPolicy(doc), nil
}

func (c *client) RouteTableFor(ctx context.Context, subnetID, vpcID string) (live.RouteTable, error) {
	if subnetID != "" {
		out, err := c.ec2.DescribeRouteTables(ctx, &ec2.DescribeRouteTablesInput{
			Filters: []ec2types.Filter{{Name: aws.String("association.subnet-id"), Values: []string{subnetID}}},
		})
		if err != nil {
			return live.RouteTable{}, classify(err)
		}
		if len(out.RouteTables) > 0 {
			return routeTable(out.RouteTables[0]), nil
		}
	}
	out, err := c.ec2.DescribeRouteTables(ctx, &ec2.DescribeRouteTablesInput{
		Filters: []ec2types.Filter{
			{Name: aws.String("vpc-id"), Values: []string{vpcID}},
			{Name: aws.String("association.main"), Values: []string{"true"}},
		},
	})
	if err != nil {
		return live.RouteTable{}, classify(err)
	}
	if len(out.RouteTables) == 0 {
		return live.RouteTable{}, live.ErrNotFound
	}
	return routeTable(out.RouteTables[0]), nil
}

func (c *client) RouteTableByID(ctx context.Context, id string) (live.RouteTable, error) {
	out, err := c.ec2.DescribeRouteTables(ctx, &ec2.DescribeRouteTablesInput{RouteTableIds: []string{id}})
	if err != nil {
		return live.RouteTable{}, classify(err)
	}
	if len(out.RouteTables) == 0 {
		return live.RouteTable{}, live.ErrNotFound
	}
	return routeTable(out.RouteTables[0]), nil
}

func routeTable(rt ec2types.RouteTable) live.RouteTable {
	out := live.RouteTable{ID: aws.ToString(rt.RouteTableId), VPCID: aws.ToString(rt.VpcId)}
	for _, r := range rt.Routes {
		if r.State == ec2types.RouteStateBlackhole {
			continue
		}
		route := live.Route{Destination: graph.FirstNonEmpty(aws.ToString(r.DestinationCidrBlock), aws.ToString(r.DestinationPrefixListId), aws.ToString(r.DestinationIpv6CidrBlock))}
		switch {
		case r.GatewayId != nil:
			id := *r.GatewayId
			route.Target = id
			switch {
			case id == "local":
				route.TargetKind = graph.TargetLocal
			case strings.HasPrefix(id, "igw-"):
				route.TargetKind = graph.TargetInternetGateway
			case strings.HasPrefix(id, "vpce-"):
				route.TargetKind = graph.TargetGatewayEndpoint
			default:
				route.TargetKind = graph.TargetOther
			}
		case r.NatGatewayId != nil:
			route.TargetKind, route.Target = graph.TargetNATGateway, *r.NatGatewayId
		case r.TransitGatewayId != nil:
			route.TargetKind, route.Target = graph.TargetTransitGateway, *r.TransitGatewayId
		default:
			route.TargetKind = graph.TargetOther
			route.Target = graph.FirstNonEmpty(
				aws.ToString(r.VpcPeeringConnectionId),
				aws.ToString(r.NetworkInterfaceId),
				aws.ToString(r.EgressOnlyInternetGatewayId),
				aws.ToString(r.CarrierGatewayId),
				aws.ToString(r.LocalGatewayId),
				aws.ToString(r.CoreNetworkArn),
				aws.ToString(r.InstanceId),
			)
		}
		out.Routes = append(out.Routes, route)
	}
	return out
}

func (c *client) Subnet(ctx context.Context, id string) (live.SubnetInfo, error) {
	out, err := c.ec2.DescribeSubnets(ctx, &ec2.DescribeSubnetsInput{SubnetIds: []string{id}})
	if err != nil {
		return live.SubnetInfo{}, classify(err)
	}
	if len(out.Subnets) == 0 {
		return live.SubnetInfo{}, live.ErrNotFound
	}
	s := out.Subnets[0]
	return live.SubnetInfo{ID: aws.ToString(s.SubnetId), VPCID: aws.ToString(s.VpcId), CIDR: aws.ToString(s.CidrBlock), AZ: aws.ToString(s.AvailabilityZone)}, nil
}

func (c *client) InternetGateway(ctx context.Context, id string) (live.IGWInfo, error) {
	out, err := c.ec2.DescribeInternetGateways(ctx, &ec2.DescribeInternetGatewaysInput{InternetGatewayIds: []string{id}})
	if err != nil {
		return live.IGWInfo{}, classify(err)
	}
	if len(out.InternetGateways) == 0 {
		return live.IGWInfo{}, live.ErrNotFound
	}
	g := out.InternetGateways[0]
	info := live.IGWInfo{ID: aws.ToString(g.InternetGatewayId)}
	if len(g.Attachments) > 0 {
		info.VPCID = aws.ToString(g.Attachments[0].VpcId)
	}
	return info, nil
}

func (c *client) NATGateway(ctx context.Context, id string) (live.NATInfo, error) {
	out, err := c.ec2.DescribeNatGateways(ctx, &ec2.DescribeNatGatewaysInput{NatGatewayIds: []string{id}})
	if err != nil {
		return live.NATInfo{}, classify(err)
	}
	if len(out.NatGateways) == 0 {
		return live.NATInfo{}, live.ErrNotFound
	}
	n := out.NatGateways[0]
	return live.NATInfo{ID: aws.ToString(n.NatGatewayId), SubnetID: aws.ToString(n.SubnetId)}, nil
}

func (c *client) VPCEndpoint(ctx context.Context, id string) (live.EndpointInfo, error) {
	out, err := c.ec2.DescribeVpcEndpoints(ctx, &ec2.DescribeVpcEndpointsInput{VpcEndpointIds: []string{id}})
	if err != nil {
		return live.EndpointInfo{}, classify(err)
	}
	if len(out.VpcEndpoints) == 0 {
		return live.EndpointInfo{}, live.ErrNotFound
	}
	e := out.VpcEndpoints[0]
	info := live.EndpointInfo{
		ID: aws.ToString(e.VpcEndpointId), VPCID: aws.ToString(e.VpcId), Type: string(e.VpcEndpointType),
		Service: aws.ToString(e.ServiceName), RouteTables: e.RouteTableIds,
	}
	if e.PolicyDocument != nil {
		info.Policy = graph.RawPolicy(*e.PolicyDocument)
	}
	return info, nil
}

// maxPages bounds how many pages one listing reads.
const maxPages = 10

func (c *client) NetworkACLFor(ctx context.Context, subnetID string) (live.ACLInfo, error) {
	out, err := c.ec2.DescribeNetworkAcls(ctx, &ec2.DescribeNetworkAclsInput{
		Filters: []ec2types.Filter{{Name: aws.String("association.subnet-id"), Values: []string{subnetID}}},
	})
	if err != nil {
		return live.ACLInfo{}, classify(err)
	}
	if len(out.NetworkAcls) == 0 {
		return live.ACLInfo{}, live.ErrNotFound
	}
	a := out.NetworkAcls[0]
	info := live.ACLInfo{ID: aws.ToString(a.NetworkAclId), VPCID: aws.ToString(a.VpcId)}
	for _, as := range a.Associations {
		if id := aws.ToString(as.SubnetId); id != "" {
			info.Subnets = append(info.Subnets, id)
		}
	}
	for _, e := range a.Entries {
		entry := graph.ACLEntry{
			RuleNumber: intPtr(int(aws.ToInt32(e.RuleNumber))),
			Direction:  "ingress",
			Action:     string(e.RuleAction),
			Protocol:   graph.CanonProtocol(aws.ToString(e.Protocol)),
			CIDRBlock:  aws.ToString(e.CidrBlock),
			IPv6CIDR:   aws.ToString(e.Ipv6CidrBlock),
		}
		if aws.ToBool(e.Egress) {
			entry.Direction = "egress"
		}
		if entry.Protocol == "tcp" || entry.Protocol == "udp" {
			from, to := 0, 65535
			if e.PortRange != nil {
				from, to = int(aws.ToInt32(e.PortRange.From)), int(aws.ToInt32(e.PortRange.To))
			}
			entry.FromPort, entry.ToPort = &from, &to
		}
		info.Entries = append(info.Entries, entry)
	}
	return info, nil
}

func intPtr(n int) *int { return &n }

func (c *client) PrefixList(ctx context.Context, id string) (live.PrefixListInfo, error) {
	info := live.PrefixListInfo{ID: id}
	var token *string
	for page := 0; page < maxPages; page++ {
		out, err := c.ec2.GetManagedPrefixListEntries(ctx, &ec2.GetManagedPrefixListEntriesInput{PrefixListId: aws.String(id), NextToken: token})
		if err != nil {
			return live.PrefixListInfo{}, classify(err)
		}
		for _, e := range out.Entries {
			if cidr := aws.ToString(e.Cidr); cidr != "" {
				info.CIDRs = append(info.CIDRs, cidr)
			}
		}
		if token = out.NextToken; token == nil {
			return info, nil
		}
	}
	// More entries than one review reads: the list is not fully stated, so it is not used.
	return live.PrefixListInfo{}, errors.New("request failed")
}

func (c *client) SecurityGroup(ctx context.Context, id string) (live.SecurityGroupInfo, error) {
	info := live.SecurityGroupInfo{ID: id}
	var token *string
	for page := 0; page < maxPages; page++ {
		out, err := c.ec2.DescribeSecurityGroupRules(ctx, &ec2.DescribeSecurityGroupRulesInput{
			Filters:   []ec2types.Filter{{Name: aws.String("group-id"), Values: []string{id}}},
			NextToken: token,
		})
		if err != nil {
			return live.SecurityGroupInfo{}, classify(err)
		}
		for _, r := range out.SecurityGroupRules {
			rule := graph.SGRule{Direction: "ingress", Protocol: sgProtocol(aws.ToString(r.IpProtocol))}
			if aws.ToBool(r.IsEgress) {
				rule.Direction = "egress"
			}
			if r.FromPort != nil && aws.ToInt32(r.FromPort) >= 0 {
				rule.FromPort = intPtr(int(*r.FromPort))
			}
			if r.ToPort != nil && aws.ToInt32(r.ToPort) >= 0 {
				rule.ToPort = intPtr(int(*r.ToPort))
			}
			if v := aws.ToString(r.CidrIpv4); v != "" {
				rule.CIDRBlocks = []string{v}
			}
			if v := aws.ToString(r.CidrIpv6); v != "" {
				rule.IPv6CIDRs = []string{v}
			}
			if r.ReferencedGroupInfo != nil && r.ReferencedGroupInfo.GroupId != nil {
				rule.SecurityGroup = []string{*r.ReferencedGroupInfo.GroupId}
			}
			if v := aws.ToString(r.PrefixListId); v != "" {
				rule.PrefixLists = []string{v}
			}
			info.Rules = append(info.Rules, rule)
		}
		if token = out.NextToken; token == nil {
			return info, nil
		}
	}
	return live.SecurityGroupInfo{}, errors.New("request failed")
}

// sgProtocol names a security group rule's protocol the way the plan loaders do: "-1" for all.
func sgProtocol(p string) string {
	if p == "6" {
		return "tcp"
	}
	return p
}

func (c *client) KeyPolicy(ctx context.Context, keyID string) (graph.RawPolicy, error) {
	out, err := c.kms.GetKeyPolicy(ctx, &kms.GetKeyPolicyInput{KeyId: aws.String(keyID), PolicyName: aws.String("default")})
	if err != nil {
		return nil, classify(err)
	}
	if out.Policy == nil {
		return nil, live.ErrNotFound
	}
	return graph.RawPolicy(*out.Policy), nil
}
