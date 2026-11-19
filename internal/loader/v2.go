package loader

import (
	"regexp"
	"sort"
	"strconv"

	"github.com/gutehall/Sightline/internal/graph"
)

// v2Folds collects what the v2 loaders fold into other nodes: a KMS alias into its key, a
// separate policy resource into its key, secret, table, or VPC endpoint, separate endpoint
// route-table or security-group associations into their endpoint, and separate network ACL rule
// and association resources into their ACL. Both input loaders fill it and apply it once at the end.
type v2Folds struct {
	alias          map[string]string          // key id or arn -> alias name
	keyPolicy      map[string]graph.RawPolicy // key id or arn
	secretPolicy   map[string]graph.RawPolicy // secret arn or name
	tablePolicy    map[string]graph.RawPolicy // table arn or name
	endpointPolicy map[string]graph.RawPolicy // vpc endpoint id -> policy
	endpointRTs    map[string][]string        // gateway vpc endpoint id -> route table ids
	endpointSGs    map[string][]string        // interface vpc endpoint id -> security group ids
	aclSubnets     map[string][]string        // acl id -> subnet ids
	aclEntries     map[string][]graph.ACLEntry
	prefixCIDRs    map[string][]string // prefix list id -> CIDRs from separate entry resources
}

func newV2Folds() *v2Folds {
	return &v2Folds{
		alias:          map[string]string{},
		keyPolicy:      map[string]graph.RawPolicy{},
		secretPolicy:   map[string]graph.RawPolicy{},
		tablePolicy:    map[string]graph.RawPolicy{},
		endpointPolicy: map[string]graph.RawPolicy{},
		endpointRTs:    map[string][]string{},
		endpointSGs:    map[string][]string{},
		aclSubnets:     map[string][]string{},
		aclEntries:     map[string][]graph.ACLEntry{},
		prefixCIDRs:    map[string][]string{},
	}
}

func (f *v2Folds) addAlias(target, alias string) {
	if target == "" || alias == "" {
		return
	}
	// Several aliases on one key: keep the smallest, so the name is stable.
	if cur, ok := f.alias[target]; !ok || alias < cur {
		f.alias[target] = alias
	}
}

// apply folds everything into the graph's nodes.
func (f *v2Folds) apply(g *graph.Graph) {
	for i := range g.Resources {
		n := &g.Resources[i]
		switch n.Type {
		case graph.TypeKMSKey:
			for _, k := range []string{n.ID, n.ARN} {
				if a, ok := f.alias[k]; ok && k != "" {
					n.Name = a
				}
				if p, ok := f.keyPolicy[k]; ok && k != "" && len(n.Policy) == 0 {
					n.Policy = p
				}
			}
		case graph.TypeSecret:
			for _, k := range []string{n.ARN, n.Name} {
				if p, ok := f.secretPolicy[k]; ok && k != "" && len(n.Policy) == 0 {
					n.Policy = p
				}
			}
		case graph.TypeDynamoDBTable:
			for _, k := range []string{n.ARN, n.Name} {
				if p, ok := f.tablePolicy[k]; ok && k != "" && len(n.Policy) == 0 {
					n.Policy = p
				}
			}
		case graph.TypeVPCGatewayEndpoint:
			for _, k := range []string{n.ID, n.Address} {
				if k == "" {
					continue
				}
				n.RouteTables = appendUnique(n.RouteTables, f.endpointRTs[k]...)
				if p, ok := f.endpointPolicy[k]; ok && len(n.Policy) == 0 {
					n.Policy = p
				}
			}
		case graph.TypeVPCInterfaceEndpoint:
			for _, k := range []string{n.ID, n.Address} {
				if k == "" {
					continue
				}
				n.SecurityGroups = appendUnique(n.SecurityGroups, f.endpointSGs[k]...)
				if p, ok := f.endpointPolicy[k]; ok && len(n.Policy) == 0 {
					n.Policy = p
				}
			}
		case graph.TypePrefixList:
			for _, k := range []string{n.ID, n.Address} {
				if k != "" {
					n.CIDRs = appendUnique(n.CIDRs, f.prefixCIDRs[k]...)
				}
			}
			sort.Strings(n.CIDRs)
		case graph.TypeNetworkACL:
			done := map[string]bool{}
			for _, k := range []string{n.ID, n.Address} {
				if k == "" || done[k] {
					continue // a CloudFormation node's id is its address: fold it once
				}
				done[k] = true
				n.Subnets = appendUnique(n.Subnets, f.aclSubnets[k]...)
				n.Entries = append(n.Entries, f.aclEntries[k]...)
			}
			sortEntries(n.Entries)
			for _, e := range n.Entries {
				if e.Direction != "" {
					n.StatedDirections = appendUnique(n.StatedDirections, e.Direction)
				}
			}
			sort.Strings(n.StatedDirections)
		}
	}
}

func appendUnique(list []string, add ...string) []string {
	seen := map[string]bool{}
	for _, s := range list {
		seen[s] = true
	}
	for _, s := range add {
		if !seen[s] {
			seen[s] = true
			list = append(list, s)
		}
	}
	return list
}

// sortEntries orders entries by direction, then rule number, so a rerun diffs clean. A partial entry
// without a number sorts last in its direction.
func sortEntries(es []graph.ACLEntry) {
	num := func(e graph.ACLEntry) int {
		if e.RuleNumber == nil {
			return 1 << 30
		}
		return *e.RuleNumber
	}
	sort.SliceStable(es, func(i, j int) bool {
		if es[i].Direction != es[j].Direction {
			return es[i].Direction < es[j].Direction
		}
		return num(es[i]) < num(es[j])
	})
}

// finishEntry sets Partial when the plan does not fully state the entry: it has no rule number,
// direction, action, protocol, or CIDR, or it is a TCP or UDP entry without both ports.
func finishEntry(e graph.ACLEntry) graph.ACLEntry {
	e.Protocol = graph.CanonProtocol(e.Protocol)
	complete := e.RuleNumber != nil && (e.Direction == "ingress" || e.Direction == "egress") &&
		(e.Action == "allow" || e.Action == "deny") && e.Protocol != "" && (e.CIDRBlock != "" || e.IPv6CIDR != "")
	if complete && (e.Protocol == "tcp" || e.Protocol == "udp") && (e.FromPort == nil || e.ToPort == nil) {
		complete = false
	}
	e.Partial = !complete
	return e
}

var arnRegionAccount = regexp.MustCompile(`^arn:[a-z-]+:[a-z0-9-]+:([a-z0-9-]*):([0-9]{12}|):`)

// regionAndAccount reads the region and account out of an ARN.
func regionAndAccount(arn string) (region, account string) {
	if m := arnRegionAccount.FindStringSubmatch(arn); m != nil {
		return m[1], m[2]
	}
	return "", ""
}

// intOf reads a number that a plan or template may give as a number or a string.
func intOf(v any) *int {
	switch x := v.(type) {
	case float64:
		n := int(x)
		return &n
	case string:
		if n, err := strconv.Atoi(x); err == nil {
			return &n
		}
	}
	return nil
}
