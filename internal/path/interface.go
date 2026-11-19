package path

import (
	"net/netip"
	"strings"

	"github.com/gutehall/Sightline/internal/graph"
	"github.com/gutehall/Sightline/internal/policy"
	"github.com/gutehall/Sightline/internal/verdict"
)

// reach is the subnet's path to S3. The route-based paths (gateway endpoint, NAT, Transit Gateway)
// are judged by reachBase. An interface endpoint needs no route: its network interfaces are
// reachable over the VPC's local route, so it is judged here and can prove a path the routes do not.
//
// An interface endpoint proves the path only when everything it depends on is in the plan and
// holds: it is in the subnet's VPC, it has a subnet in the plan, private DNS is on, its policy is
// full access, and a security group on it allows TCP 443 from the subnet's CIDR. A security group
// that names another security group or a prefix list as the source cannot be proved, because the
// workload's own security group is not in the plan, so the result stays unknown. A PrivateLink
// service the plan does not describe could proxy S3, so a subnet that would otherwise be
// unreachable is unknown instead.
func (ix *index) reach(s graph.Resource) (string, []string) {
	result, evidence := ix.reachBase(s)
	if result == verdict.Reachable {
		return result, evidence
	}

	var maybe [][]string
	var notes []string
	for _, ep := range ix.ifaceEPs {
		if ix.kindOf(ep.Service) != thisService {
			continue
		}
		m, ev := ix.evalInterfaceEndpoint(s, ep)
		switch m {
		case policy.Yes:
			return verdict.Reachable, append([]string{"subnet:" + s.Address}, ev...)
		case policy.Maybe:
			maybe = append(maybe, ev)
		default:
			notes = append(notes, ev...)
		}
	}
	if len(maybe) > 0 {
		out := []string{"subnet:" + s.Address}
		for _, ev := range maybe {
			out = append(out, ev...)
		}
		return verdict.Unknown, out
	}
	evidence = append(evidence, notes...)

	if result == verdict.Unreachable {
		for _, ep := range ix.ifaceEPs {
			if ix.kindOf(ep.Service) != privateLinkService || !sameVPCOrUnknown(s, ep) {
				continue
			}
			return verdict.Unknown, append(evidence, "unknown:PrivateLink endpoint "+ep.Address+" to service "+ep.Service+
				" is not described in the plan; it could proxy S3")
		}
	}
	return result, evidence
}

type serviceClass int

const (
	otherAWSService serviceClass = iota
	thisService                  // an endpoint for the service the index judges
	privateLinkService
)

// serviceKind classifies an endpoint's service name. An AWS service looks like
// com.amazonaws.<region>.<service>. Anything else, including com.amazonaws.vpce.<region>.vpce-svc-...,
// is a PrivateLink service.
func (ix *index) kindOf(service string) serviceClass {
	if strings.Contains(service, "${") {
		return privateLinkService // not resolved: cannot be called an AWS service
	}
	if !strings.HasPrefix(service, "com.amazonaws.") || strings.Contains(service, ".vpce.") || strings.Contains(service, "vpce-svc-") {
		return privateLinkService
	}
	if strings.HasSuffix(service, ix.svc.suffix) {
		return thisService
	}
	return otherAWSService
}

func sameVPCOrUnknown(s, ep graph.Resource) bool {
	return s.VPCID == "" || ep.VPCID == "" || s.VPCID == ep.VPCID
}

// evalInterfaceEndpoint judges one interface endpoint for S3 from one subnet. Yes proves the path,
// No proves this endpoint cannot serve the subnet, Maybe leaves it undecided. Evidence names each hop;
// a Maybe or No names why with an "unknown:" or "blocked:" entry.
func (ix *index) evalInterfaceEndpoint(s, ep graph.Resource) (policy.Match, []string) {
	ev := []string{"interface-endpoint:" + ep.Address}
	if s.VPCID != "" && ep.VPCID != "" && s.VPCID != ep.VPCID {
		return policy.No, nil // another VPC: reaching it would need a hop that is not modeled
	}
	var undecided []string
	if s.VPCID == "" || ep.VPCID == "" {
		undecided = append(undecided, "unknown:the VPC of the subnet or the endpoint is not in the plan")
	}

	// Its subnet.
	var epSubnet *graph.Resource
	for _, id := range ep.Subnets {
		if sub, ok := ix.subnetBy[id]; ok {
			epSubnet = &sub
			break
		}
	}
	if epSubnet == nil {
		undecided = append(undecided, "unknown:the endpoint's subnets are not in the plan")
	} else {
		ev = append(ev, "endpoint-subnet:"+epSubnet.Address)
	}

	// Private DNS: without it a workload must use the endpoint's own DNS name.
	switch {
	case ep.PrivateDNS == nil:
		undecided = append(undecided, "unknown:whether private DNS is enabled is not in the plan")
	case !*ep.PrivateDNS:
		undecided = append(undecided, "unknown:private DNS is not enabled, so a workload reaches the endpoint only by its own DNS name")
	}

	// Its policy.
	switch m, why := ix.endpointPolicy(ep); m {
	case policy.No:
		return policy.No, append(ev, "blocked:interface "+why)
	case policy.Maybe:
		undecided = append(undecided, "unknown:interface "+why)
	}

	// Its security groups: allow TCP 443 from the subnet's CIDR.
	sg, sgEv := ix.endpointSecurityGroups(s, ep)
	ev = append(ev, sgEv...)
	switch sg {
	case policy.No:
		return policy.No, append(ev, "blocked:no security group on the endpoint allows TCP 443 from the subnet")
	case policy.Maybe:
		undecided = append(undecided, "unknown:a security group on the endpoint cannot be proved to allow TCP 443 from the subnet")
	}

	if len(undecided) > 0 {
		return policy.Maybe, append(ev, undecided...)
	}
	return policy.Yes, ev
}

func (ix *index) endpointSecurityGroups(s, ep graph.Resource) (policy.Match, []string) {
	if len(ep.SecurityGroups) == 0 {
		return policy.Maybe, []string{"unknown:the endpoint names no security group, so the VPC default applies, which is not modeled"}
	}
	subnet, err := netip.ParsePrefix(s.CIDRBlock)
	if err != nil {
		return policy.Maybe, []string{"unknown:the subnet's CIDR is not in the plan"}
	}
	best := policy.No
	var ev []string
	for _, id := range ep.SecurityGroups {
		sg, ok := ix.sgs[id]
		if !ok {
			best = max(best, policy.Maybe)
			ev = append(ev, "unknown:security group "+id+" is not in the plan")
			continue
		}
		rules := append(append([]graph.SGRule{}, sg.Rules...), ix.sgRulesOf(sg)...)
		m, why := ix.allowsHTTPSFrom(rules, subnet)
		switch m {
		case policy.Yes:
			return policy.Yes, append(ev, "security-group:"+sg.Address+" ("+why+")")
		case policy.Maybe:
			best = policy.Maybe
			ev = append(ev, "security-group:"+sg.Address+" ("+why+")")
		}
	}
	return best, ev
}

func (ix *index) sgRulesOf(sg graph.Resource) []graph.SGRule {
	var out []graph.SGRule
	seen := map[string]bool{}
	for _, k := range []string{sg.ID, sg.Address} {
		if k == "" || seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, ix.sgRules[k]...)
	}
	return out
}

// allowsHTTPSFrom reports whether ingress rules allow TCP 443 from a subnet's CIDR. A rule whose
// source is another security group is Maybe: the workload's security group is not in the plan. A
// prefix list is matched like a CIDR on the rule when the plan states its CIDRs: a CIDR that holds
// the whole subnet allows, a list that holds none of it does not, and a CIDR that covers only part
// of the subnet leaves the answer Maybe. A list the plan does not state is Maybe.
func (ix *index) allowsHTTPSFrom(rules []graph.SGRule, subnet netip.Prefix) (policy.Match, string) {
	best, why := policy.No, "no ingress rule for TCP 443 from this subnet"
	for _, r := range rules {
		if r.Direction != "ingress" || !coversPort443(r) {
			continue
		}
		for _, c := range r.CIDRBlocks {
			p, err := netip.ParsePrefix(c)
			if err != nil {
				continue
			}
			switch {
			case p.Contains(subnet.Addr()) && p.Bits() <= subnet.Bits():
				return policy.Yes, "ingress TCP 443 from " + c
			case p.Overlaps(subnet):
				best, why = policy.Maybe, "ingress TCP 443 from "+c+", which covers only part of the subnet"
			}
		}
		for _, id := range r.PrefixLists {
			ps, ok := ix.prefixCIDRs(id)
			if !ok {
				best, why = policy.Maybe, "ingress TCP 443 from prefix list "+id+", whose CIDRs the plan does not state"
				continue
			}
			for _, p := range ps {
				switch {
				case p.Contains(subnet.Addr()) && p.Bits() <= subnet.Bits():
					return policy.Yes, "ingress TCP 443 from " + p.String() + " in prefix list " + id
				case p.Overlaps(subnet):
					best, why = policy.Maybe, "ingress TCP 443 from "+p.String()+" in prefix list "+id+", which covers only part of the subnet"
				}
			}
		}
		if len(r.SecurityGroup) > 0 {
			best, why = policy.Maybe, "ingress TCP 443 from a security group, which cannot be matched to the subnet"
		}
	}
	return best, why
}

func coversPort443(r graph.SGRule) bool {
	switch strings.ToLower(r.Protocol) {
	case "-1", "all":
		return true
	case "tcp", "6":
		if r.FromPort == nil || r.ToPort == nil {
			return true // a TCP rule with no ports is all ports
		}
		return *r.FromPort <= 443 && 443 <= *r.ToPort
	}
	return false
}
