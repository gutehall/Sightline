package loader

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/gutehall/Sightline/internal/graph"
)

// CFNOptions fill values a template leaves symbolic. Without them, AWS::AccountId and
// AWS::Region stay as ${AWS::AccountId} and ${AWS::Region} placeholders in the graph.
type CFNOptions struct {
	AccountID string
	Region    string
}

type cfnTemplate struct {
	Resources  *map[string]cfnResource `json:"Resources"`
	Parameters map[string]struct {
		Default any `json:"Default"`
	} `json:"Parameters"`
}

type cfnResource struct {
	Type       string         `json:"Type"`
	Properties map[string]any `json:"Properties"`
}

type cfnChangeSet struct {
	Changes *[]struct {
		ResourceChange struct {
			Action            string `json:"Action"`
			LogicalResourceID string `json:"LogicalResourceId"`
		} `json:"ResourceChange"`
	} `json:"Changes"`
}

// LoadCloudFormationTemplate loads a template for a new stack: every resource is a create.
// The template is JSON (aws cloudformation get-template, or cdk synth) or YAML, the form
// most templates are written in. The suffix is not checked.
func LoadCloudFormationTemplate(templatePath string, opts CFNOptions) (*graph.Graph, *Report, error) {
	data, err := os.ReadFile(templatePath)
	if err != nil {
		return nil, nil, err
	}
	return parseCloudFormation(data, nil, opts, "cloudformation", "")
}

// LoadCloudFormationChangeSet loads a change set (aws cloudformation describe-change-set JSON)
// together with the template it applies. The change set gives each resource's action; the
// template gives its properties. Resources the change set removes are not in the resulting
// state and are not nodes. Resources the change set does not mention are no-ops.
func LoadCloudFormationChangeSet(changeSetPath, templatePath string, opts CFNOptions) (*graph.Graph, *Report, error) {
	csData, err := os.ReadFile(changeSetPath)
	if err != nil {
		return nil, nil, err
	}
	tplData, err := os.ReadFile(templatePath)
	if err != nil {
		return nil, nil, err
	}
	return ParseCloudFormationChangeSet(csData, tplData, opts)
}

// ParseCloudFormationChangeSet is LoadCloudFormationChangeSet on bytes.
func ParseCloudFormationChangeSet(changeSet, template []byte, opts CFNOptions) (*graph.Graph, *Report, error) {
	var cs cfnChangeSet
	if err := json.NewDecoder(bytes.NewReader(changeSet)).Decode(&cs); err != nil {
		return nil, nil, fmt.Errorf("%w: change set: %v", ErrInvalidPlan, err)
	}
	if cs.Changes == nil {
		return nil, nil, fmt.Errorf("%w: change set has no Changes", ErrInvalidPlan)
	}
	actions := map[string]string{}
	for _, c := range *cs.Changes {
		actions[c.ResourceChange.LogicalResourceID] = c.ResourceChange.Action
	}
	return parseCloudFormation(template, actions, opts, "cloudformation", "")
}

// ParseCloudFormationTemplate is LoadCloudFormationTemplate on bytes. source is the graph
// source kind: "cloudformation" or "cdk".
func ParseCloudFormationTemplate(template []byte, opts CFNOptions, source string) (*graph.Graph, *Report, error) {
	return parseCloudFormation(template, nil, opts, source, "")
}

// cfnChange maps a change set action to a graph change. ok is false for a removed resource.
func cfnChange(actions map[string]string, logical string) (change string, ok bool) {
	if actions == nil {
		return "create", true
	}
	switch actions[logical] {
	case "":
		return "no-op", true
	case "Add", "Import":
		return "create", true
	case "Remove":
		return "", false
	}
	return "update", true // Modify, Dynamic
}

type cfnCtx struct {
	opts        CFNOptions
	refs        map[string]string // logical id -> key other nodes use to refer to it
	types       map[string]string // logical id -> CloudFormation type
	params      map[string]any
	secretNames map[string]string // logical id -> secret name
}

// parseCloudFormation builds the graph. prefix is put in front of every address and of every
// id other nodes use to refer to a resource, so templates from several stacks cannot collide.
func parseCloudFormation(data []byte, actions map[string]string, opts CFNOptions, source, prefix string) (*graph.Graph, *Report, error) {
	data, err := templateJSON(data)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: template must be JSON or YAML: %v", ErrInvalidPlan, err)
	}
	var tpl cfnTemplate
	if err := json.NewDecoder(bytes.NewReader(data)).Decode(&tpl); err != nil {
		return nil, nil, fmt.Errorf("%w: template must be JSON or YAML: %v", ErrInvalidPlan, err)
	}
	if tpl.Resources == nil {
		return nil, nil, fmt.Errorf("%w: template has no Resources", ErrInvalidPlan)
	}
	res := *tpl.Resources

	logicals := make([]string, 0, len(res))
	for id := range res {
		logicals = append(logicals, id)
	}
	sort.Strings(logicals)

	c := &cfnCtx{opts: opts, refs: map[string]string{}, types: map[string]string{}, params: map[string]any{}, secretNames: map[string]string{}}
	for name, p := range tpl.Parameters {
		c.params[name] = p.Default
	}
	for _, id := range logicals {
		r := res[id]
		c.types[id] = r.Type
		c.refs[id] = prefix + id
		if r.Type == "AWS::SecretsManager::Secret" {
			c.secretNames[id] = prefix + id
		}
	}
	for _, id := range logicals {
		r := res[id]
		if r.Properties == nil {
			continue
		}
		resolvedName := func(prop string) string {
			v, ok := r.Properties[prop]
			if !ok || v == nil {
				return ""
			}
			s, ok := c.resolve(v).(string)
			if !ok || s == "" || strings.Contains(s, "${unresolved:") || hasSecret(s) {
				return ""
			}
			return s
		}
		switch r.Type {
		case "AWS::S3::Bucket":
			if n := resolvedName("BucketName"); n != "" {
				c.refs[id] = n
			}
		case "AWS::IAM::Role":
			if n := resolvedName("RoleName"); n != "" {
				c.refs[id] = n
			}
		case "AWS::IAM::ManagedPolicy":
			if n := resolvedName("ManagedPolicyName"); n != "" {
				c.refs[id] = n
			}
		case "AWS::SecretsManager::Secret":
			if n := resolvedName("Name"); n != "" {
				c.secretNames[id] = n
			}
		case "AWS::DynamoDB::Table":
			if n := resolvedName("TableName"); n != "" {
				c.refs[id] = n // Ref to a table is its name
			}
		}
	}

	g := &graph.Graph{Version: graph.Version, Source: graph.Source{Kind: source}, Resources: []graph.Resource{}}
	rep := &Report{}
	subnetRT := map[string]string{} // subnet ref -> route table ref, from associations
	tgwAssoc := map[string]string{} // attachment ref -> Transit Gateway route table ref
	folds := newV2Folds()
	igwVPC := map[string]string{} // igw ref -> vpc, from gateway attachments

	for _, id := range logicals {
		r := res[id]
		if r.Type == "AWS::CDK::Metadata" {
			continue // tooling metadata, not infrastructure
		}
		if hasSecret(id) || hasSecret(r.Type) {
			return nil, nil, fmt.Errorf("%w: a logical id or type held a secret-shaped value", ErrInvalidPlan)
		}
		chg, present := cfnChange(actions, id)
		if !present {
			continue
		}
		props := map[string]any{}
		if r.Properties != nil {
			props, _ = c.resolve(r.Properties).(map[string]any)
		}
		scrub(props, prefix+id, "properties", rep)
		a := attrs(props)

		switch r.Type {
		case "AWS::EC2::SubnetRouteTableAssociation":
			subnetRT[a.str("SubnetId")] = a.str("RouteTableId")
			continue
		case "AWS::KMS::Alias":
			folds.addAlias(a.str("TargetKeyId"), a.str("AliasName"))
			// A Ref to the key is its id, and GetAtt Arn its ARN: fold under both.
			folds.addAlias(c.keyARN(c.keyOf(a.str("TargetKeyId"))), a.str("AliasName"))
			continue
		case "AWS::SecretsManager::ResourcePolicy":
			pol, err := docOf(a["ResourcePolicy"])
			if err != nil {
				return nil, nil, fmt.Errorf("%w: %s: %v", ErrInvalidPlan, prefix+id, err)
			}
			if pol != nil {
				folds.secretPolicy[a.str("SecretId")] = pol
			}
			continue
		case "AWS::EC2::SubnetNetworkAclAssociation":
			if id, sub := a.str("NetworkAclId"), a.str("SubnetId"); id != "" && sub != "" {
				folds.aclSubnets[id] = append(folds.aclSubnets[id], sub)
			}
			continue
		case "AWS::EC2::NetworkAclEntry":
			if id := a.str("NetworkAclId"); id != "" {
				dir := "ingress"
				if a.str("Egress") == "true" || a["Egress"] == true {
					dir = "egress"
				}
				e := graph.ACLEntry{RuleNumber: intOf(a["RuleNumber"]), Direction: dir, Action: a.str("RuleAction"), Protocol: aclProtocol(a["Protocol"]),
					CIDRBlock: a.str("CidrBlock"), IPv6CIDR: a.str("Ipv6CidrBlock")}
				if pr, ok := a["PortRange"].(map[string]any); ok {
					e.FromPort, e.ToPort = intOf(pr["From"]), intOf(pr["To"])
				}
				folds.aclEntries[id] = append(folds.aclEntries[id], finishEntry(e))
			}
			continue
		case "AWS::EC2::TransitGatewayRouteTableAssociation":
			tgwAssoc[a.str("TransitGatewayAttachmentId")] = a.str("TransitGatewayRouteTableId")
			continue
		case "AWS::EC2::TransitGatewayRouteTablePropagation":
			continue // see the Terraform loader: only VPC CIDR routes, other attachment kinds are not modeled
		case "AWS::EC2::VPCGatewayAttachment":
			if gw := a.str("InternetGatewayId"); gw != "" {
				igwVPC[gw] = a.str("VpcId")
			}
			continue
		}

		nodes, known, err := c.convert(id, prefix+id, r.Type, chg, a)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %s: %v", ErrInvalidPlan, prefix+id, err)
		}
		if !known {
			g.Skipped = append(g.Skipped, graph.Skipped{Address: prefix + id, Type: r.Type})
			continue
		}
		for i := range nodes {
			if f := requiredMissing(&nodes[i]); f != "" {
				if secretDroppedFor(rep, prefix+id) {
					return nil, nil, fmt.Errorf("%w: %s: %w (%s)", ErrInvalidPlan, prefix+id, errSecretRequired, f)
				}
				return nil, nil, fmt.Errorf("%w: %s: required field %s is missing", ErrInvalidPlan, prefix+id, f)
			}
		}
		g.Resources = append(g.Resources, nodes...)
	}

	for i := range g.Resources {
		n := &g.Resources[i]
		switch n.Type {
		case graph.TypeSubnet:
			if rt, ok := subnetRT[n.ID]; ok {
				n.RouteTable = rt
			}
		case graph.TypeInternetGateway:
			if vpc, ok := igwVPC[n.ID]; ok {
				n.VPCID = vpc
			}
		case graph.TypeTransitGatewayAttachment:
			if rt, ok := tgwAssoc[n.ID]; ok {
				n.RouteTable = rt
			}
		}
	}
	folds.apply(g)
	synthesizeEndpointRoutes(g)
	return g, rep, nil
}

func (c *cfnCtx) account() string {
	if c.opts.AccountID != "" {
		return c.opts.AccountID
	}
	return "${AWS::AccountId}"
}

func (c *cfnCtx) region() string {
	if c.opts.Region != "" {
		return c.opts.Region
	}
	return "${AWS::Region}"
}

// convert maps one CloudFormation resource to graph nodes. known is false for a type that
// is not modeled in v1 (it is skipped and named).
func (c *cfnCtx) convert(id, addr, typ, chg string, a attrs) (nodes []graph.Resource, known bool, err error) {
	base := func(t string) graph.Resource {
		return graph.Resource{Address: addr, Change: chg, Type: t}
	}
	key := c.refs[id]
	switch typ {
	case "AWS::S3::Bucket":
		n := base(graph.TypeS3Bucket)
		n.Name, n.ARN, n.AccountID, n.Region = key, "arn:aws:s3:::"+key, c.opts.AccountID, c.opts.Region
		return []graph.Resource{n}, true, nil
	case "AWS::S3::BucketPolicy":
		n := base(graph.TypeS3BucketPolicy)
		n.Bucket = a.str("Bucket")
		n.Policy, err = docOf(a["PolicyDocument"])
		return []graph.Resource{n}, true, err
	case "AWS::IAM::Role":
		n := base(graph.TypeIAMRole)
		n.Name, n.ARN, n.AccountID = key, "arn:aws:iam::"+c.account()+":role/"+key, c.opts.AccountID
		n.PermissionsBoundary = a.str("PermissionsBoundary")
		if n.AssumeRolePolicy, err = docOf(a["AssumeRolePolicyDocument"]); err != nil {
			return nil, true, err
		}
		nodes = []graph.Resource{n}
		for i, p := range a.list("Policies") {
			pa := attrs(p)
			in := graph.Resource{Address: fmt.Sprintf("%s/Policies[%d]", addr, i), Change: chg, Type: graph.TypeIAMPolicy, Name: pa.str("PolicyName"), Role: key}
			if in.Policy, err = docOf(pa["PolicyDocument"]); err != nil {
				return nil, true, err
			}
			nodes = append(nodes, in)
		}
		for i, arn := range a.strs("ManagedPolicyArns") {
			nodes = append(nodes, graph.Resource{Address: fmt.Sprintf("%s/ManagedPolicyArns[%d]", addr, i), Change: chg, Type: graph.TypeIAMPolicyAttach, Role: key, PolicyARN: arn})
		}
		return nodes, true, nil
	case "AWS::IAM::Policy":
		roles := a.strs("Roles")
		if len(roles) == 0 {
			return nil, false, nil // attached only to users or groups: not modeled
		}
		doc, err := docOf(a["PolicyDocument"])
		if err != nil {
			return nil, true, err
		}
		for i, role := range roles {
			nodes = append(nodes, graph.Resource{Address: fmt.Sprintf("%s[%d]", addr, i), Change: chg, Type: graph.TypeIAMPolicy, Name: a.str("PolicyName"), Role: role, Policy: doc})
		}
		return nodes, true, nil
	case "AWS::IAM::ManagedPolicy":
		doc, err := docOf(a["PolicyDocument"])
		if err != nil {
			return nil, true, err
		}
		arn := "arn:aws:iam::" + c.account() + ":policy/" + key
		roles := a.strs("Roles")
		if len(roles) == 0 {
			return []graph.Resource{{Address: addr, Change: chg, Type: graph.TypeIAMPolicy, Name: key, ARN: arn, Policy: doc}}, true, nil
		}
		for i, role := range roles {
			nodes = append(nodes, graph.Resource{Address: fmt.Sprintf("%s[%d]", addr, i), Change: chg, Type: graph.TypeIAMPolicy, Name: key, ARN: arn, Role: role, Policy: doc})
		}
		return nodes, true, nil
	case "AWS::EC2::SecurityGroup":
		n := base(graph.TypeSecurityGroup)
		n.ID, n.VPCID = key, a.str("VpcId")
		for _, r := range a.list("SecurityGroupIngress") {
			n.Rules = append(n.Rules, cfnRule("ingress", attrs(r)))
		}
		for _, r := range a.list("SecurityGroupEgress") {
			n.Rules = append(n.Rules, cfnRule("egress", attrs(r)))
		}
		return []graph.Resource{n}, true, nil
	case "AWS::EC2::SecurityGroupIngress", "AWS::EC2::SecurityGroupEgress":
		n := base(graph.TypeSecurityGroupRule)
		dir := "ingress"
		if typ == "AWS::EC2::SecurityGroupEgress" {
			dir = "egress"
		}
		n.SecurityGroup = a.str("GroupId")
		rule := cfnRule(dir, a)
		n.Rule = &rule
		return []graph.Resource{n}, true, nil
	case "AWS::EC2::Subnet":
		n := base(graph.TypeSubnet)
		n.ID, n.VPCID, n.CIDRBlock, n.AvailabilityZone = key, a.str("VpcId"), a.str("CidrBlock"), a.str("AvailabilityZone")
		return []graph.Resource{n}, true, nil
	case "AWS::EC2::RouteTable":
		n := base(graph.TypeRouteTable)
		n.ID, n.VPCID = key, a.str("VpcId")
		return []graph.Resource{n}, true, nil
	case "AWS::EC2::Route":
		n := base(graph.TypeRoute)
		n.RouteTable = a.str("RouteTableId")
		n.Destination = graph.FirstNonEmpty(a.str("DestinationCidrBlock"), a.str("DestinationIpv6CidrBlock"), a.str("DestinationPrefixListId"))
		switch {
		case a.str("GatewayId") != "":
			gw := a.str("GatewayId")
			n.Target = gw
			switch {
			case gw == "local":
				n.TargetKind = graph.TargetLocal
			case c.isType(gw, "AWS::EC2::InternetGateway") || strings.HasPrefix(gw, "igw-"):
				n.TargetKind = graph.TargetInternetGateway
			default:
				n.TargetKind = graph.TargetOther
			}
		case a.str("NatGatewayId") != "":
			n.TargetKind, n.Target = graph.TargetNATGateway, a.str("NatGatewayId")
		case a.str("VpcEndpointId") != "":
			n.TargetKind, n.Target = graph.TargetGatewayEndpoint, a.str("VpcEndpointId")
		case a.str("TransitGatewayId") != "":
			n.TargetKind, n.Target = graph.TargetTransitGateway, a.str("TransitGatewayId")
		default:
			n.TargetKind = graph.TargetOther
			for _, k := range []string{"VpcPeeringConnectionId", "NetworkInterfaceId", "EgressOnlyInternetGatewayId", "CarrierGatewayId", "LocalGatewayId", "InstanceId"} {
				if v := a.str(k); v != "" {
					n.Target = v
					break
				}
			}
		}
		return []graph.Resource{n}, true, nil
	case "AWS::EC2::TransitGateway":
		n := base(graph.TypeTransitGateway)
		n.ID = key
		n.DefaultAssociation = cfnEnabled(a, "DefaultRouteTableAssociation")
		n.DefaultPropagation = cfnEnabled(a, "DefaultRouteTablePropagation")
		return []graph.Resource{n}, true, nil
	case "AWS::EC2::TransitGatewayAttachment":
		n := base(graph.TypeTransitGatewayAttachment)
		n.ID, n.TransitGateway, n.VPCID, n.Subnets = key, a.str("TransitGatewayId"), a.str("VpcId"), a.strs("SubnetIds")
		return []graph.Resource{n}, true, nil
	case "AWS::EC2::TransitGatewayRouteTable":
		n := base(graph.TypeTransitGatewayRouteTable)
		n.ID, n.TransitGateway = key, a.str("TransitGatewayId")
		return []graph.Resource{n}, true, nil
	case "AWS::EC2::TransitGatewayRoute":
		n := base(graph.TypeTransitGatewayRoute)
		n.RouteTable, n.Destination, n.Attachment = a.str("TransitGatewayRouteTableId"), a.str("DestinationCidrBlock"), a.str("TransitGatewayAttachmentId")
		n.Blackhole = a.str("Blackhole") == "true" || a["Blackhole"] == true
		return []graph.Resource{n}, true, nil
	case "AWS::KMS::Key":
		n := base(graph.TypeKMSKey)
		n.ID, n.Name, n.ARN = key, key, c.keyARN(key)
		n.Region, n.AccountID = c.opts.Region, c.opts.AccountID
		n.Policy, err = docOf(a["KeyPolicy"])
		return []graph.Resource{n}, true, err
	case "AWS::SecretsManager::Secret":
		n := base(graph.TypeSecret)
		n.Name = graph.FirstNonEmpty(a.str("Name"), key)
		n.ARN = c.secretARN(n.Name)
		n.Region, n.AccountID = c.opts.Region, c.opts.AccountID
		return []graph.Resource{n}, true, nil
	case "AWS::DynamoDB::Table":
		n := base(graph.TypeDynamoDBTable)
		n.Name = graph.FirstNonEmpty(a.str("TableName"), key)
		n.ARN = c.tableARN(n.Name)
		n.Region, n.AccountID = c.opts.Region, c.opts.AccountID
		if rp, ok := a["ResourcePolicy"].(map[string]any); ok {
			n.Policy, err = docOf(rp["PolicyDocument"])
		}
		return []graph.Resource{n}, true, err
	case "AWS::EC2::NetworkAcl":
		n := base(graph.TypeNetworkACL)
		n.ID, n.VPCID = key, a.str("VpcId")
		return []graph.Resource{n}, true, nil
	case "AWS::EC2::PrefixList":
		n := base(graph.TypePrefixList)
		n.ID, n.Name = key, a.str("PrefixListName")
		for _, e := range a.list("Entries") {
			if cidr := attrs(e).str("Cidr"); cidr != "" {
				n.CIDRs = append(n.CIDRs, cidr)
			}
		}
		return []graph.Resource{n}, true, nil
	case "AWS::EC2::NatGateway":
		n := base(graph.TypeNATGateway)
		n.ID, n.Subnet = key, a.str("SubnetId")
		return []graph.Resource{n}, true, nil
	case "AWS::EC2::InternetGateway":
		n := base(graph.TypeInternetGateway)
		n.ID = key
		return []graph.Resource{n}, true, nil
	case "AWS::EC2::VPCEndpoint":
		if t := a.str("VpcEndpointType"); t == "Interface" {
			n := base(graph.TypeVPCInterfaceEndpoint)
			n.ID, n.VPCID, n.Service = key, a.str("VpcId"), a.str("ServiceName")
			n.Subnets, n.SecurityGroups = a.strs("SubnetIds"), a.strs("SecurityGroupIds")
			switch v := a["PrivateDnsEnabled"].(type) {
			case bool:
				n.PrivateDNS = &v
			case string:
				b := v == "true"
				n.PrivateDNS = &b
			}
			n.Policy, err = docOf(a["PolicyDocument"])
			return []graph.Resource{n}, true, err
		} else if t != "" && t != "Gateway" {
			return nil, false, nil // other endpoint types (Gateway Load Balancer, ...) are skipped
		}
		n := base(graph.TypeVPCGatewayEndpoint)
		n.ID, n.VPCID, n.Service, n.RouteTables = key, a.str("VpcId"), a.str("ServiceName"), a.strs("RouteTableIds")
		n.Policy, err = docOf(a["PolicyDocument"])
		return []graph.Resource{n}, true, err
	}
	return nil, false, nil
}

// The ARNs of resources whose physical id CloudFormation generates cannot be known from a template.
// They are built the same way everywhere (key id = the node's key, a secret's random suffix =
// RANDOM) so a Ref or GetAtt and the node agree, and a policy that names them by pattern still matches.
func (c *cfnCtx) keyARN(key string) string {
	return "arn:aws:kms:" + c.region() + ":" + c.account() + ":key/" + key
}

func (c *cfnCtx) secretARN(name string) string {
	return "arn:aws:secretsmanager:" + c.region() + ":" + c.account() + ":secret:" + name + "-RANDOM"
}

func (c *cfnCtx) tableARN(name string) string {
	return "arn:aws:dynamodb:" + c.region() + ":" + c.account() + ":table/" + name
}

// keyOf maps a Ref to a key (its id) or an ARN back to the key reference.
func (c *cfnCtx) keyOf(ref string) string { return ref }

func (c *cfnCtx) isType(ref, cfnType string) bool {
	for id, k := range c.refs {
		if k == ref && c.types[id] == cfnType {
			return true
		}
	}
	return false
}

// cfnEnabled reads a CloudFormation "enable"/"disable" property. Absent means the default: enable.
func cfnEnabled(a attrs, k string) *bool {
	v := a.str(k) != "disable"
	return &v
}

func cfnRule(direction string, a attrs) graph.SGRule {
	r := graph.SGRule{Direction: direction, Protocol: a.str("IpProtocol")}
	if v, ok := a.integer("FromPort"); ok {
		r.FromPort = &v
	}
	if v, ok := a.integer("ToPort"); ok {
		r.ToPort = &v
	}
	if v := graph.FirstNonEmpty(a.str("CidrIp")); v != "" {
		r.CIDRBlocks = []string{v}
	}
	if v := a.str("CidrIpv6"); v != "" {
		r.IPv6CIDRs = []string{v}
	}
	for _, k := range []string{"SourceSecurityGroupId", "DestinationSecurityGroupId"} {
		if v := a.str(k); v != "" {
			r.SecurityGroup = append(r.SecurityGroup, v)
		}
	}
	for _, k := range []string{"SourcePrefixListId", "DestinationPrefixListId"} {
		if v := a.str(k); v != "" {
			r.PrefixLists = append(r.PrefixLists, v)
		}
	}
	return r
}

// docOf turns a resolved policy document (object or JSON string) into compact JSON. An absent document is nil.
func docOf(v any) (graph.RawPolicy, error) {
	if v == nil {
		return nil, nil
	}
	if s, ok := v.(string); ok {
		if s == "" {
			return nil, nil
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(s), &obj); err != nil {
			return nil, fmt.Errorf("policy document is not a JSON object: %v", err)
		}
		var buf bytes.Buffer
		if err := json.Compact(&buf, []byte(s)); err != nil {
			return nil, fmt.Errorf("policy document is not JSON: %v", err)
		}
		return buf.Bytes(), nil
	}
	if _, ok := v.(map[string]any); !ok {
		return nil, fmt.Errorf("policy document must be an object")
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return b, nil
}

// --- intrinsic functions ---

var subVar = regexp.MustCompile(`\$\{([^}]+)\}`)

func unresolved(name string) string { return "${unresolved:" + name + "}" }

// resolve replaces Ref, Fn::GetAtt, Fn::Sub and Fn::Join with strings. Any other intrinsic
// becomes a ${unresolved:...} placeholder, which an engine must treat as unknown.
func (c *cfnCtx) resolve(v any) any {
	switch t := v.(type) {
	case map[string]any:
		if len(t) == 1 {
			for k, arg := range t {
				if k == "Ref" || strings.HasPrefix(k, "Fn::") {
					return c.intrinsic(k, arg)
				}
			}
		}
		out := make(map[string]any, len(t))
		for k, x := range t {
			out[k] = c.resolve(x)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = c.resolve(x)
		}
		return out
	}
	return v
}

func (c *cfnCtx) intrinsic(name string, arg any) any {
	switch name {
	case "Ref":
		s, _ := arg.(string)
		return c.ref(s)
	case "Fn::GetAtt":
		var res, attr string
		switch a := arg.(type) {
		case []any:
			if len(a) == 2 {
				res, _ = a[0].(string)
				attr, _ = a[1].(string)
			}
		case string:
			if p := strings.SplitN(a, ".", 2); len(p) == 2 {
				res, attr = p[0], p[1]
			}
		}
		return c.getAtt(res, attr)
	case "Fn::Sub":
		switch a := arg.(type) {
		case string:
			return c.sub(a, nil)
		case []any:
			if len(a) == 2 {
				s, _ := a[0].(string)
				vars, _ := c.resolve(a[1]).(map[string]any)
				return c.sub(s, vars)
			}
		}
	case "Fn::Join":
		if a, ok := arg.([]any); ok && len(a) == 2 {
			delim, _ := a[0].(string)
			list, _ := c.resolve(a[1]).([]any)
			parts := make([]string, len(list))
			for i, x := range list {
				parts[i] = fmt.Sprint(x)
			}
			return strings.Join(parts, delim)
		}
	}
	return unresolved(name)
}

func (c *cfnCtx) ref(name string) string {
	switch name {
	case "AWS::AccountId":
		return c.account()
	case "AWS::Region":
		return c.region()
	case "AWS::Partition":
		return "aws"
	}
	if k, ok := c.refs[name]; ok {
		switch c.types[name] {
		case "AWS::IAM::ManagedPolicy":
			return "arn:aws:iam::" + c.account() + ":policy/" + k // Ref returns the ARN
		case "AWS::SecretsManager::Secret":
			return c.secretARN(c.secretNames[name]) // Ref returns the ARN
		}
		return k
	}
	if d, ok := c.params[name]; ok && d != nil {
		return fmt.Sprint(d)
	}
	return "${" + name + "}"
}

func (c *cfnCtx) getAtt(res, attr string) string {
	k, ok := c.refs[res]
	if !ok {
		return "${" + res + "." + attr + "}"
	}
	switch {
	case attr == "Arn" && c.types[res] == "AWS::S3::Bucket":
		return "arn:aws:s3:::" + k
	case attr == "Arn" && c.types[res] == "AWS::IAM::Role":
		return "arn:aws:iam::" + c.account() + ":role/" + k
	case attr == "Arn" && c.types[res] == "AWS::IAM::ManagedPolicy":
		return "arn:aws:iam::" + c.account() + ":policy/" + k
	case attr == "GroupId" && c.types[res] == "AWS::EC2::SecurityGroup":
		return k
	case attr == "Arn" && c.types[res] == "AWS::KMS::Key":
		return c.keyARN(k)
	case attr == "Arn" && c.types[res] == "AWS::DynamoDB::Table":
		return c.tableARN(k)
	case attr == "Arn" && c.types[res] == "AWS::SecretsManager::Secret":
		return c.secretARN(c.secretNames[res])
	}
	return "${" + res + "." + attr + "}"
}

func (c *cfnCtx) sub(s string, vars map[string]any) string {
	return subVar.ReplaceAllStringFunc(s, func(m string) string {
		name := m[2 : len(m)-1]
		switch {
		case strings.HasPrefix(name, "!"):
			return "${" + name[1:] + "}"
		case vars != nil && vars[name] != nil:
			return fmt.Sprint(vars[name])
		case strings.Contains(name, "."):
			p := strings.SplitN(name, ".", 2)
			return c.getAtt(p[0], p[1])
		}
		return c.ref(name)
	})
}

// --- shared graph normalization ---

// synthesizeEndpointRoutes adds the route a gateway endpoint creates in each route table it is
// attached to, unless the graph already has one. AWS adds this managed prefix-list route
// itself, so CloudFormation and Terraform plans do not list it.
func synthesizeEndpointRoutes(g *graph.Graph) {
	have := map[string]bool{}
	for _, r := range g.Resources {
		if r.Type == graph.TypeRoute && r.TargetKind == graph.TargetGatewayEndpoint {
			have[r.RouteTable+"|"+r.Target] = true
		}
	}
	var add []graph.Resource
	for _, e := range g.Resources {
		if e.Type != graph.TypeVPCGatewayEndpoint {
			continue
		}
		for _, rt := range e.RouteTables {
			if have[rt+"|"+e.ID] {
				continue
			}
			add = append(add, graph.Resource{
				Address:     e.Address + "/route/" + rt,
				Change:      e.Change,
				Type:        graph.TypeRoute,
				RouteTable:  rt,
				Destination: "prefix-list:" + e.Service,
				TargetKind:  graph.TargetGatewayEndpoint,
				Target:      e.ID,
			})
		}
	}
	g.Resources = append(g.Resources, add...)
}

// aclProtocol reads a network ACL entry protocol, which a template gives as a number or a string.
func aclProtocol(v any) string {
	switch x := v.(type) {
	case float64:
		return strconv.Itoa(int(x))
	case string:
		return x
	}
	return ""
}
