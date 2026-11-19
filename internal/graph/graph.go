// Package graph is the normalized resource graph. It mirrors schemas/graph.schema.json.
package graph

import (
	"encoding/json"
	"strings"
)

// Version is the graph schema version.
const Version = 1

// Resource types in the v1 set.
const (
	TypeS3Bucket           = "s3_bucket"
	TypeS3BucketPolicy     = "s3_bucket_policy"
	TypeIAMRole            = "iam_role"
	TypeIAMPolicy          = "iam_policy"
	TypeIAMPolicyAttach    = "iam_policy_attachment"
	TypeSecurityGroup      = "security_group"
	TypeSecurityGroupRule  = "security_group_rule"
	TypeSubnet             = "subnet"
	TypeRouteTable         = "route_table"
	TypeRoute              = "route"
	TypeNATGateway         = "nat_gateway"
	TypeInternetGateway    = "internet_gateway"
	TypeVPCGatewayEndpoint = "vpc_gateway_endpoint"

	TypeVPCInterfaceEndpoint = "vpc_interface_endpoint"

	// v2: the data plane and network ACLs.
	TypeKMSKey        = "kms_key"
	TypeSecret        = "secret"
	TypeDynamoDBTable = "dynamodb_table"
	TypeNetworkACL    = "network_acl"
	TypePrefixList    = "prefix_list"

	TypeTransitGateway           = "transit_gateway"
	TypeTransitGatewayAttachment = "transit_gateway_attachment"
	TypeTransitGatewayRouteTable = "transit_gateway_route_table"
	TypeTransitGatewayRoute      = "transit_gateway_route"
)

// Route target kinds.
const (
	TargetInternetGateway = "internet_gateway"
	TargetNATGateway      = "nat_gateway"
	TargetGatewayEndpoint = "vpc_gateway_endpoint"
	TargetTransitGateway  = "transit_gateway"
	TargetLocal           = "local"
	TargetOther           = "other"
)

// Graph is the loader output that later commands read.
type Graph struct {
	Version   int        `json:"version"`
	Source    Source     `json:"source"`
	SCP       RawPolicy  `json:"scp,omitempty"`
	Resources []Resource `json:"resources"`
	Skipped   []Skipped  `json:"skipped,omitempty"`
}

// Source says which input produced the graph.
type Source struct {
	Kind string `json:"kind"`
}

// Skipped names a resource type outside the v1 set. It is not a node.
type Skipped struct {
	Address string `json:"address"`
	Type    string `json:"type"`
}

// RawPolicy is a policy document kept as JSON.
type RawPolicy = json.RawMessage

// SGRule is one security group rule.
type SGRule struct {
	Direction     string   `json:"direction"`
	Protocol      string   `json:"protocol"`
	FromPort      *int     `json:"from_port,omitempty"`
	ToPort        *int     `json:"to_port,omitempty"`
	CIDRBlocks    []string `json:"cidr_blocks,omitempty"`
	IPv6CIDRs     []string `json:"ipv6_cidr_blocks,omitempty"`
	SecurityGroup []string `json:"security_groups,omitempty"`
	PrefixLists   []string `json:"prefix_list_ids,omitempty"`
}

// ACLEntry is one numbered network ACL rule.
type ACLEntry struct {
	RuleNumber *int   `json:"rule_number,omitempty"`
	Direction  string `json:"direction,omitempty"` // "ingress" or "egress"
	Action     string `json:"action,omitempty"`    // "allow" or "deny"
	Protocol   string `json:"protocol,omitempty"`
	CIDRBlock  string `json:"cidr_block,omitempty"`
	IPv6CIDR   string `json:"ipv6_cidr_block,omitempty"`
	FromPort   *int   `json:"from_port,omitempty"`
	ToPort     *int   `json:"to_port,omitempty"`
	Partial    bool   `json:"partial,omitempty"`
}

// Resource is one graph node. Which fields are set depends on Type.
type Resource struct {
	Address string `json:"address"`
	Change  string `json:"change,omitempty"`
	Type    string `json:"type"`

	Name      string `json:"name,omitempty"`
	ARN       string `json:"arn,omitempty"`
	ID        string `json:"id,omitempty"`
	Region    string `json:"region,omitempty"`
	AccountID string `json:"account_id,omitempty"`

	Bucket              string    `json:"bucket,omitempty"`
	Policy              RawPolicy `json:"policy,omitempty"`
	AssumeRolePolicy    RawPolicy `json:"assume_role_policy,omitempty"`
	PermissionsBoundary string    `json:"permissions_boundary,omitempty"`
	Role                string    `json:"role,omitempty"`
	PolicyARN           string    `json:"policy_arn,omitempty"`

	VPCID            string   `json:"vpc_id,omitempty"`
	CIDRBlock        string   `json:"cidr_block,omitempty"`
	AvailabilityZone string   `json:"availability_zone,omitempty"`
	RouteTable       string   `json:"route_table,omitempty"`
	Subnets          []string `json:"subnets,omitempty"`
	Subnet           string   `json:"subnet,omitempty"`

	Destination string `json:"destination,omitempty"`
	TargetKind  string `json:"target_kind,omitempty"`
	Target      string `json:"target,omitempty"`

	// Prefix list: the CIDRs the plan states for it.
	CIDRs []string `json:"cidrs,omitempty"`

	Service     string   `json:"service,omitempty"`
	RouteTables []string `json:"route_tables,omitempty"`

	// Interface endpoint: its network interfaces sit in Subnets, guarded by SecurityGroups.
	SecurityGroups []string `json:"security_group_ids,omitempty"`
	PrivateDNS     *bool    `json:"private_dns_enabled,omitempty"`

	// Network ACL. Subnets are the subnets it is associated with. StatedDirections lists the
	// directions the plan states ("ingress", "egress"), including a stated empty list. An entry the
	// plan does not fully state is kept with Partial set.
	Entries          []ACLEntry `json:"entries,omitempty"`
	StatedDirections []string   `json:"stated_directions,omitempty"`

	// Transit Gateway. An attachment lists the subnets it sits in (Subnets) and the Transit
	// Gateway route table it is associated with (RouteTable). A route in a Transit Gateway route
	// table names its route table (RouteTable) and the attachment it sends traffic to (Attachment).
	TransitGateway     string `json:"transit_gateway,omitempty"`
	Attachment         string `json:"attachment,omitempty"`
	Blackhole          bool   `json:"blackhole,omitempty"`
	DefaultAssociation *bool  `json:"default_route_table_association,omitempty"`
	DefaultPropagation *bool  `json:"default_route_table_propagation,omitempty"`

	SecurityGroup string   `json:"security_group,omitempty"`
	Rule          *SGRule  `json:"rule,omitempty"`
	Rules         []SGRule `json:"rules,omitempty"`
}

// FirstNonEmpty returns the first non-empty string in vs, or "".
func FirstNonEmpty(vs ...string) string {
	for _, v := range vs {
		if v != "" {
			return v
		}
	}
	return ""
}

// CanonProtocol normalizes network protocol numbers and names (for example "6" -> "tcp", "all" -> "-1").
func CanonProtocol(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "6", "tcp":
		return "tcp"
	case "17", "udp":
		return "udp"
	case "1", "icmp":
		return "icmp"
	case "58", "icmpv6":
		return "icmpv6"
	case "-1", "all":
		return "-1"
	}
	return strings.ToLower(strings.TrimSpace(p))
}
