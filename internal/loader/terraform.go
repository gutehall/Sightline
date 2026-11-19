// Package loader turns plan inputs into the normalized graph.
package loader

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/gutehall/Sightline/internal/graph"
)

// ErrInvalidPlan means the input is not a Terraform plan. Commands map it to exit code 2.
var ErrInvalidPlan = errors.New("not a Terraform plan")

type plan struct {
	FormatVersion   *string           `json:"format_version"`
	ResourceChanges *[]resourceChange `json:"resource_changes"`
}

type resourceChange struct {
	Address string `json:"address"`
	Type    string `json:"type"`
	Change  struct {
		Actions        []string       `json:"actions"`
		After          map[string]any `json:"after"`
		AfterSensitive any            `json:"after_sensitive"`
	} `json:"change"`
}

// LoadTerraformPlan reads a Terraform plan JSON file into the graph. It never touches the network.
func LoadTerraformPlan(path string) (*graph.Graph, *Report, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	return ParseTerraformPlan(data)
}

// ParseTerraformPlan converts Terraform plan JSON into the graph.
// A type outside the v1 set is recorded in Skipped and is not a node.
// A value Terraform marks sensitive, a private-key header, or an access-key id (AKIA or ASIA) in any
// value is removed and recorded in the Report.
// If a required field held such a value, the error wraps ErrInvalidPlan (exit code 2).
func ParseTerraformPlan(data []byte) (*graph.Graph, *Report, error) {
	var p plan
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&p); err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrInvalidPlan, err)
	}
	if p.FormatVersion == nil || p.ResourceChanges == nil {
		return nil, nil, fmt.Errorf("%w: missing format_version or resource_changes", ErrInvalidPlan)
	}
	rep := &Report{}
	assoc := map[string]string{}    // subnet id -> route table id
	tgwAssoc := map[string]string{} // Transit Gateway attachment id -> Transit Gateway route table id
	folds := newV2Folds()

	g := &graph.Graph{
		Version:   graph.Version,
		Source:    graph.Source{Kind: "terraform"},
		Resources: []graph.Resource{},
	}
	for _, rc := range *p.ResourceChanges {
		// An address or type that is itself secret-shaped cannot be named safely.
		if hasSecret(rc.Address) || hasSecret(rc.Type) {
			return nil, nil, fmt.Errorf("%w: a resource address or type held a secret-shaped value", ErrInvalidPlan)
		}
		if rc.Change.After != nil {
			// Terraform marks sensitive values in after_sensitive and keeps them in after. Drop those
			// first, then scrub the values Terraform did not mark.
			dropSensitive(rc.Change.After, rc.Change.AfterSensitive, rc.Address, "after", rep)
			scrub(rc.Change.After, rc.Address, "after", rep)
		}
		chg := change(rc.Change.Actions)
		switch rc.Type {
		case "aws_kms_alias":
			if chg != "delete" {
				a := attrs(rc.Change.After)
				folds.addAlias(a.str("target_key_id"), a.str("name"))
			}
			continue
		case "aws_kms_key_policy":
			if chg != "delete" {
				a := attrs(rc.Change.After)
				pol, err := a.policy("policy")
				if err != nil {
					return nil, nil, fmt.Errorf("%w: %s: %v", ErrInvalidPlan, rc.Address, err)
				}
				if k := a.str("key_id"); k != "" && pol != nil {
					folds.keyPolicy[k] = pol
				}
			}
			continue
		case "aws_secretsmanager_secret_policy":
			if chg != "delete" {
				a := attrs(rc.Change.After)
				pol, err := a.policy("policy")
				if err != nil {
					return nil, nil, fmt.Errorf("%w: %s: %v", ErrInvalidPlan, rc.Address, err)
				}
				if k := a.str("secret_arn"); k != "" && pol != nil {
					folds.secretPolicy[k] = pol
				}
			}
			continue
		case "aws_dynamodb_resource_policy":
			if chg != "delete" {
				a := attrs(rc.Change.After)
				pol, err := a.policy("policy")
				if err != nil {
					return nil, nil, fmt.Errorf("%w: %s: %v", ErrInvalidPlan, rc.Address, err)
				}
				if k := a.str("resource_arn"); k != "" && pol != nil {
					folds.tablePolicy[k] = pol
				}
			}
			continue
		case "aws_vpc_endpoint_route_table_association":
			if chg != "delete" {
				a := attrs(rc.Change.After)
				if ep, rt := a.str("vpc_endpoint_id"), a.str("route_table_id"); ep != "" && rt != "" {
					folds.endpointRTs[ep] = append(folds.endpointRTs[ep], rt)
				}
			}
			continue
		case "aws_vpc_endpoint_policy":
			if chg != "delete" {
				a := attrs(rc.Change.After)
				pol, err := a.policy("policy")
				if err != nil {
					return nil, nil, fmt.Errorf("%w: %s: %v", ErrInvalidPlan, rc.Address, err)
				}
				if ep := a.str("vpc_endpoint_id"); ep != "" && pol != nil {
					folds.endpointPolicy[ep] = pol
				}
			}
			continue
		case "aws_vpc_endpoint_security_group_association":
			if chg != "delete" {
				a := attrs(rc.Change.After)
				if ep, sg := a.str("vpc_endpoint_id"), a.str("security_group_id"); ep != "" && sg != "" {
					folds.endpointSGs[ep] = append(folds.endpointSGs[ep], sg)
				}
			}
			continue
		case "aws_network_acl_association":
			if chg != "delete" {
				a := attrs(rc.Change.After)
				if id, sub := a.str("network_acl_id"), a.str("subnet_id"); id != "" && sub != "" {
					folds.aclSubnets[id] = append(folds.aclSubnets[id], sub)
				}
			}
			continue
		case "aws_ec2_managed_prefix_list_entry":
			if chg != "delete" {
				a := attrs(rc.Change.After)
				if id, cidr := a.str("prefix_list_id"), a.str("cidr"); id != "" && cidr != "" {
					folds.prefixCIDRs[id] = append(folds.prefixCIDRs[id], cidr)
				}
			}
			continue
		case "aws_network_acl_rule":
			if chg != "delete" {
				a := attrs(rc.Change.After)
				if id := a.str("network_acl_id"); id != "" {
					dir := "ingress"
					if eg, _ := a["egress"].(bool); eg {
						dir = "egress"
					}
					folds.aclEntries[id] = append(folds.aclEntries[id], finishEntry(graph.ACLEntry{
						RuleNumber: intOf(a["rule_number"]), Direction: dir, Action: a.str("rule_action"), Protocol: a.str("protocol"),
						CIDRBlock: a.str("cidr_block"), IPv6CIDR: a.str("ipv6_cidr_block"), FromPort: intOf(a["from_port"]), ToPort: intOf(a["to_port"]),
					}))
				}
			}
			continue
		case "aws_ec2_transit_gateway_route_table_association":
			// Folded into the attachment's route_table; not a node and not skipped.
			if chg != "delete" {
				a := attrs(rc.Change.After)
				if att := a.str("transit_gateway_attachment_id"); att != "" {
					tgwAssoc[att] = a.str("transit_gateway_route_table_id")
				}
			}
			continue
		case "aws_ec2_transit_gateway_route_table_propagation":
			// Propagation only adds VPC CIDR routes. Routes from other attachment kinds (VPN,
			// Direct Connect, peering) are not modeled, and the path engine treats a Transit
			// Gateway with those in the plan as not fully described.
			continue
		}
		if rc.Type == "aws_route_table_association" {
			// Folded into the subnet's route_table; not a node and not skipped.
			if chg != "delete" {
				a := attrs(rc.Change.After)
				if sub := a.str("subnet_id"); sub != "" {
					assoc[sub] = a.str("route_table_id")
				}
			}
			continue
		}
		nodes, known, err := convert(rc)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %s: %v", ErrInvalidPlan, rc.Address, err)
		}
		if !known || len(nodes) == 0 {
			g.Skipped = append(g.Skipped, graph.Skipped{Address: rc.Address, Type: rc.Type})
			continue
		}
		for i := range nodes {
			if f := requiredMissing(&nodes[i]); f != "" {
				if secretDroppedFor(rep, rc.Address) {
					return nil, nil, fmt.Errorf("%w: %s: %w (%s)", ErrInvalidPlan, rc.Address, errSecretRequired, f)
				}
				return nil, nil, fmt.Errorf("%w: %s: required field %s is missing", ErrInvalidPlan, rc.Address, f)
			}
		}
		g.Resources = append(g.Resources, nodes...)
	}
	for i := range g.Resources {
		if n := &g.Resources[i]; n.Type == graph.TypeSubnet {
			if rt, ok := assoc[n.ID]; ok {
				n.RouteTable = rt
			}
		}
	}
	for i := range g.Resources {
		if n := &g.Resources[i]; n.Type == graph.TypeTransitGatewayAttachment {
			if rt, ok := tgwAssoc[n.ID]; ok {
				n.RouteTable = rt
			}
		}
	}
	folds.apply(g)
	synthesizeEndpointRoutes(g)
	return g, rep, nil
}

// enabled reads a Terraform "enable"/"disable" attribute. Absent means the provider default: enable.
func enabled(a attrs, k string) *bool {
	v := a.str(k) != "disable"
	return &v
}

func secretDroppedFor(rep *Report, address string) bool {
	for _, d := range rep.Dropped {
		if d.Address == address {
			return true
		}
	}
	return false
}

func change(actions []string) string {
	has := func(a string) bool {
		for _, x := range actions {
			if x == a {
				return true
			}
		}
		return false
	}
	switch {
	case has("create"):
		return "create"
	case has("delete"):
		return "delete"
	case has("update"):
		return "update"
	}
	return "no-op"
}

// convert maps one resource change to one or more graph nodes. known is false for a type outside
// the modeled set (or an out-of-scope variant, such as a Gateway Load Balancer endpoint).
func convert(rc resourceChange) (nodes []graph.Resource, known bool, err error) {
	a := attrs(rc.Change.After)
	base := graph.Resource{Address: rc.Address, Change: change(rc.Change.Actions)}

	switch rc.Type {
	case "aws_s3_bucket":
		base.Type, base.Name, base.ARN = graph.TypeS3Bucket, a.str("bucket"), a.str("arn")
		base.Region = a.str("region")
	case "aws_s3_bucket_policy":
		base.Type, base.Bucket = graph.TypeS3BucketPolicy, a.str("bucket")
		if base.Policy, err = a.policy("policy"); err != nil {
			return nil, true, err
		}
	case "aws_iam_role":
		base.Type, base.Name, base.ARN = graph.TypeIAMRole, a.str("name"), a.str("arn")
		base.PermissionsBoundary = a.str("permissions_boundary")
		if base.AssumeRolePolicy, err = a.policy("assume_role_policy"); err != nil {
			return nil, true, err
		}
		nodes = []graph.Resource{base}
		roleKey := graph.FirstNonEmpty(base.Name, base.ARN)
		for i, item := range a.list("inline_policy") {
			pa := attrs(item)
			if pa.str("name") == "" && pa.str("policy") == "" {
				if _, hasPol := item["policy"]; hasPol {
					continue // Terraform's empty inline_policy {} clearing block
				}
			}
			pol, perr := pa.policy("policy")
			if perr != nil {
				return nil, true, perr
			}
			nodes = append(nodes, graph.Resource{
				Address: fmt.Sprintf("%s/inline_policy[%d]", rc.Address, i),
				Change:  base.Change,
				Type:    graph.TypeIAMPolicy,
				Name:    pa.str("name"),
				Role:    roleKey,
				Policy:  pol,
			})
		}
		for i, arn := range a.strs("managed_policy_arns") {
			if arn == "" {
				continue
			}
			nodes = append(nodes, graph.Resource{
				Address:   fmt.Sprintf("%s/managed_policy_arns[%d]", rc.Address, i),
				Change:    base.Change,
				Type:      graph.TypeIAMPolicyAttach,
				Role:      roleKey,
				PolicyARN: arn,
			})
		}
		return nodes, true, nil
	case "aws_iam_role_policy", "aws_iam_policy":
		base.Type, base.Name, base.ARN, base.Role = graph.TypeIAMPolicy, a.str("name"), a.str("arn"), a.str("role")
		if base.Policy, err = a.policy("policy"); err != nil {
			return nil, true, err
		}
	case "aws_iam_role_policy_attachment":
		base.Type, base.Role, base.PolicyARN = graph.TypeIAMPolicyAttach, a.str("role"), a.str("policy_arn")
	case "aws_iam_policy_attachment":
		roles := a.strs("roles")
		if len(roles) == 0 {
			return nil, false, nil // attached only to users or groups: not modeled
		}
		policyARN := a.str("policy_arn")
		for i, role := range roles {
			nodes = append(nodes, graph.Resource{
				Address:   fmt.Sprintf("%s[%d]", rc.Address, i),
				Change:    base.Change,
				Type:      graph.TypeIAMPolicyAttach,
				Role:      role,
				PolicyARN: policyARN,
			})
		}
		return nodes, true, nil
	case "aws_security_group":
		base.Type, base.ID, base.VPCID = graph.TypeSecurityGroup, a.str("id"), a.str("vpc_id")
		for _, dir := range []string{"ingress", "egress"} {
			for _, item := range a.list(dir) {
				base.Rules = append(base.Rules, sgRule(dir, attrs(item)))
			}
		}
	case "aws_vpc_security_group_ingress_rule", "aws_vpc_security_group_egress_rule":
		dir := "ingress"
		if rc.Type == "aws_vpc_security_group_egress_rule" {
			dir = "egress"
		}
		base.Type, base.SecurityGroup = graph.TypeSecurityGroupRule, a.str("security_group_id")
		rule := graph.SGRule{Direction: dir, Protocol: a.str("ip_protocol")}
		if v, ok := a.integer("from_port"); ok {
			rule.FromPort = &v
		}
		if v, ok := a.integer("to_port"); ok {
			rule.ToPort = &v
		}
		if v := a.str("cidr_ipv4"); v != "" {
			rule.CIDRBlocks = []string{v}
		}
		if v := a.str("cidr_ipv6"); v != "" {
			rule.IPv6CIDRs = []string{v}
		}
		if v := a.str("referenced_security_group_id"); v != "" {
			rule.SecurityGroup = []string{v}
		}
		if v := a.str("prefix_list_id"); v != "" {
			rule.PrefixLists = []string{v}
		}
		base.Rule = &rule
	case "aws_security_group_rule":
		base.Type, base.SecurityGroup = graph.TypeSecurityGroupRule, a.str("security_group_id")
		rule := sgRule(a.str("type"), a)
		base.Rule = &rule
	case "aws_subnet":
		base.Type, base.ID, base.VPCID = graph.TypeSubnet, a.str("id"), a.str("vpc_id")
		base.CIDRBlock, base.AvailabilityZone = a.str("cidr_block"), a.str("availability_zone")
		// Stand-in until aws_route_table_association is modeled. Plans may carry it here in fixtures.
		base.RouteTable = a.str("route_table_id")
	case "aws_route_table":
		base.Type, base.ID, base.VPCID = graph.TypeRouteTable, a.str("id"), a.str("vpc_id")
		nodes = []graph.Resource{base}
		rtKey := graph.FirstNonEmpty(base.ID, base.Address)
		for i, item := range a.list("route") {
			ra := attrs(item)
			dest := graph.FirstNonEmpty(ra.str("cidr_block"), ra.str("ipv6_cidr_block"), ra.str("destination_prefix_list_id"))
			kind, target := routeTarget(ra)
			nodes = append(nodes, graph.Resource{
				Address:     fmt.Sprintf("%s/route[%d]", rc.Address, i),
				Change:      base.Change,
				Type:        graph.TypeRoute,
				RouteTable:  rtKey,
				Destination: dest,
				TargetKind:  kind,
				Target:      target,
			})
		}
		return nodes, true, nil
	case "aws_route":
		base.Type, base.RouteTable = graph.TypeRoute, a.str("route_table_id")
		base.Destination = graph.FirstNonEmpty(a.str("destination_cidr_block"), a.str("destination_ipv6_cidr_block"), a.str("destination_prefix_list_id"))
		base.TargetKind, base.Target = routeTarget(a)
	case "aws_ec2_transit_gateway":
		base.Type, base.ID = graph.TypeTransitGateway, a.str("id")
		base.DefaultAssociation = enabled(a, "default_route_table_association")
		base.DefaultPropagation = enabled(a, "default_route_table_propagation")
	case "aws_ec2_transit_gateway_vpc_attachment":
		base.Type, base.ID, base.TransitGateway = graph.TypeTransitGatewayAttachment, a.str("id"), a.str("transit_gateway_id")
		base.VPCID, base.Subnets = a.str("vpc_id"), a.strs("subnet_ids")
	case "aws_ec2_transit_gateway_route_table":
		base.Type, base.ID, base.TransitGateway = graph.TypeTransitGatewayRouteTable, a.str("id"), a.str("transit_gateway_id")
	case "aws_ec2_transit_gateway_route":
		base.Type, base.RouteTable = graph.TypeTransitGatewayRoute, a.str("transit_gateway_route_table_id")
		base.Destination, base.Attachment = a.str("destination_cidr_block"), a.str("transit_gateway_attachment_id")
		base.Blackhole, _ = a["blackhole"].(bool)
	case "aws_kms_key":
		base.Type, base.ID, base.ARN = graph.TypeKMSKey, a.str("key_id"), a.str("arn")
		base.Name = base.ID
		base.Region, base.AccountID = regionAndAccount(base.ARN)
		if base.Policy, err = a.policy("policy"); err != nil {
			return nil, true, err
		}
	case "aws_secretsmanager_secret":
		base.Type, base.Name, base.ARN = graph.TypeSecret, a.str("name"), a.str("arn")
		base.Region, base.AccountID = regionAndAccount(base.ARN)
		if base.Policy, err = a.policy("policy"); err != nil {
			return nil, true, err
		}
	case "aws_dynamodb_table":
		base.Type, base.Name, base.ARN = graph.TypeDynamoDBTable, a.str("name"), a.str("arn")
		base.Region, base.AccountID = regionAndAccount(base.ARN)
	case "aws_network_acl":
		base.Type, base.ID, base.VPCID, base.Subnets = graph.TypeNetworkACL, a.str("id"), a.str("vpc_id"), a.strs("subnet_ids")
		for _, dir := range []string{"ingress", "egress"} {
			if _, stated := a[dir]; stated {
				base.StatedDirections = append(base.StatedDirections, dir)
			}
			for _, item := range a.list(dir) {
				e := attrs(item)
				base.Entries = append(base.Entries, finishEntry(graph.ACLEntry{
					RuleNumber: intOf(e["rule_no"]), Direction: dir, Action: e.str("action"), Protocol: e.str("protocol"),
					CIDRBlock: e.str("cidr_block"), IPv6CIDR: e.str("ipv6_cidr_block"), FromPort: intOf(e["from_port"]), ToPort: intOf(e["to_port"]),
				}))
			}
		}
	case "aws_ec2_managed_prefix_list":
		base.Type, base.ID, base.Name, base.ARN = graph.TypePrefixList, a.str("id"), a.str("name"), a.str("arn")
		for _, item := range a.list("entry") {
			if cidr := attrs(item).str("cidr"); cidr != "" {
				base.CIDRs = append(base.CIDRs, cidr)
			}
		}
	case "aws_nat_gateway":
		base.Type, base.ID, base.Subnet = graph.TypeNATGateway, a.str("id"), a.str("subnet_id")
	case "aws_internet_gateway":
		base.Type, base.ID, base.VPCID = graph.TypeInternetGateway, a.str("id"), a.str("vpc_id")
	case "aws_vpc_endpoint":
		if a.str("vpc_endpoint_type") == "Interface" {
			base.Type, base.ID, base.VPCID = graph.TypeVPCInterfaceEndpoint, a.str("id"), a.str("vpc_id")
			base.Service, base.Subnets, base.SecurityGroups = a.str("service_name"), a.strs("subnet_ids"), a.strs("security_group_ids")
			if v, ok := a["private_dns_enabled"].(bool); ok {
				base.PrivateDNS = &v
			}
			if base.Policy, err = a.policy("policy"); err != nil {
				return nil, true, err
			}
			break
		}
		if a.str("vpc_endpoint_type") != "Gateway" {
			return nil, false, nil // other endpoint types (Gateway Load Balancer, ...) are skipped
		}
		base.Type, base.ID, base.VPCID = graph.TypeVPCGatewayEndpoint, a.str("id"), a.str("vpc_id")
		base.Service, base.RouteTables = a.str("service_name"), a.strs("route_table_ids")
		if base.Policy, err = a.policy("policy"); err != nil {
			return nil, true, err
		}
	default:
		return nil, false, nil
	}
	return []graph.Resource{base}, true, nil
}

func routeTarget(a attrs) (kind, target string) {
	switch {
	case a.str("gateway_id") != "":
		id := a.str("gateway_id")
		switch {
		case id == "local":
			return graph.TargetLocal, id
		case strings.HasPrefix(id, "igw-"):
			return graph.TargetInternetGateway, id
		}
		return graph.TargetOther, id
	case a.str("nat_gateway_id") != "":
		return graph.TargetNATGateway, a.str("nat_gateway_id")
	case a.str("vpc_endpoint_id") != "":
		return graph.TargetGatewayEndpoint, a.str("vpc_endpoint_id")
	}
	if a.str("transit_gateway_id") != "" {
		return graph.TargetTransitGateway, a.str("transit_gateway_id")
	}
	// Not modeled (peering, network interface, ...): keep the id so the path engine can name
	// what it cannot prove.
	for _, k := range []string{"vpc_peering_connection_id", "network_interface_id", "egress_only_gateway_id", "carrier_gateway_id", "local_gateway_id", "core_network_arn", "instance_id"} {
		if v := a.str(k); v != "" {
			return graph.TargetOther, v
		}
	}
	return graph.TargetOther, ""
}

func sgRule(direction string, a attrs) graph.SGRule {
	r := graph.SGRule{
		Direction:     direction,
		Protocol:      a.str("protocol"),
		CIDRBlocks:    a.strs("cidr_blocks"),
		IPv6CIDRs:     a.strs("ipv6_cidr_blocks"),
		SecurityGroup: a.strs("security_groups"),
		PrefixLists:   a.strs("prefix_list_ids"),
	}
	if v, ok := a.integer("from_port"); ok {
		r.FromPort = &v
	}
	if v, ok := a.integer("to_port"); ok {
		r.ToPort = &v
	}
	return r
}

// attrs reads loosely typed plan attributes. Missing or unknown values read as empty.
type attrs map[string]any

func (a attrs) str(k string) string {
	s, _ := a[k].(string)
	return s
}

func (a attrs) strs(k string) []string {
	var out []string
	if l, ok := a[k].([]any); ok {
		for _, v := range l {
			if s, ok := v.(string); ok {
				out = append(out, s)
			}
		}
	}
	return out
}

func (a attrs) list(k string) []map[string]any {
	var out []map[string]any
	if l, ok := a[k].([]any); ok {
		for _, v := range l {
			if m, ok := v.(map[string]any); ok {
				out = append(out, m)
			}
		}
	}
	return out
}

func (a attrs) integer(k string) (int, bool) {
	switch v := a[k].(type) {
	case float64:
		return int(v), true
	case string:
		n, err := strconv.Atoi(v)
		return n, err == nil
	}
	return 0, false
}

// policy reads a policy document given as a JSON string, as Terraform plans carry it.
// An absent value returns nil. Invalid JSON is an error.
func (a attrs) policy(k string) (graph.RawPolicy, error) {
	s := a.str(k)
	if s == "" {
		return nil, nil
	}
	var buf bytes.Buffer
	if err := json.Compact(&buf, []byte(s)); err != nil {
		return nil, fmt.Errorf("%s is not JSON: %v", k, err)
	}
	return buf.Bytes(), nil
}
