package path

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/gutehall/Sightline/internal/graph"
	"github.com/gutehall/Sightline/internal/policy"
	"github.com/gutehall/Sightline/internal/verdict"
)

// Network ACLs are stateless, so a path through a subnet needs both directions: the request out
// (outbound TCP 443 to S3's public addresses) and the reply back (inbound TCP to the ephemeral
// ports from them). The ACL is read only when the plan states all of it: the subnet is associated
// with an ACL in the plan, both directions are stated, and every entry in them is fully stated.
// Entries are judged in rule number order and the first match wins. After the last the implicit
// deny applies. Anything the plan does not state leaves the path unknown, and unknown stays unknown.
const (
	s3Port        = 443
	ephemeralLow  = 1024
	ephemeralHigh = 65535
)

// applyACLs judges a path that was proved reachable by the routes against the network ACLs of the
// subnets it crosses. evidence is the hop list. The subnets crossed are:
//   - the source subnet and a NAT gateway's subnet ("subnet:" hops);
//   - the subnets of each Transit Gateway attachment the path uses ("tgw-attachment:" hops);
//   - the subnets of an interface endpoint ("interface-endpoint:" hops).
//
// An attachment or an endpoint has one network interface per subnet and the plan does not say which
// one carries the path, so its subnets are judged as a group: the group allows only when every
// subnet allows, blocks only when every subnet blocks, and is otherwise unknown. A subnet the path
// does not enter is not judged, so its ACL does not change the result. A subnet the plan does not
// name leaves the path unknown.
func (ix *index) applyACLs(evidence []string) (string, []string) {
	out := append([]string{}, evidence...)
	var checks []aclCheck
	var source string
	var downstream []aclCheck
	seenTGW := false
	viaEndpoint := false // the source subnet is then judged against the endpoint, not against S3
	for _, e := range evidence {
		if strings.HasPrefix(e, "interface-endpoint:") {
			viaEndpoint = true
		}
	}
	done := map[string]bool{}
	for _, e := range evidence {
		kind, addr, _ := strings.Cut(e, ":")
		switch kind {
		case "subnet":
			if source == "" {
				source = addr
			}
			if viaEndpoint && addr == source {
				done[e] = true
				continue
			}
			m, ev := ix.subnetACL(addr)
			if seenTGW {
				if !done[e] {
					downstream = append(downstream, aclCheck{m, ev})
				}
			} else if !done[e] {
				checks = append(checks, aclCheck{m, ev})
			}
			done[e] = true
		case "transit-gateway":
			seenTGW = true
		case "tgw-attachment":
			if done[e] {
				continue
			}
			done[e] = true
			att, ok := ix.tgwAtts[addr]
			if !ok || len(att.Subnets) == 0 {
				checks = append(checks, aclCheck{policy.Maybe, []string{"unknown:the subnets of Transit Gateway attachment " + addr + " are not in the plan"}})
				continue
			}
			var members []aclCheck
			for _, id := range att.Subnets {
				m, ev := ix.subnetACL(id)
				members = append(members, aclCheck{m, ev})
			}
			checks = append(checks, group(members, "Transit Gateway attachment "+addr))
		case "interface-endpoint":
			if done[e] {
				continue
			}
			done[e] = true
			checks = append(checks, ix.endpointACLs(source, addr))
		}
	}
	if len(downstream) > 0 {
		checks = append(checks, group(downstream, "the subnets after the Transit Gateway"))
	}

	blocked, undecided := false, false
	for _, c := range checks {
		out = append(out, c.ev...)
		switch c.m {
		case policy.No:
			blocked = true
		case policy.Maybe:
			undecided = true
		}
	}
	switch {
	case blocked:
		return verdict.Unreachable, out
	case undecided:
		return verdict.Unknown, out
	}
	return verdict.Reachable, out
}

type aclCheck struct {
	m  policy.Match
	ev []string
}

// group combines subnets that one hop may use any of.
func group(members []aclCheck, what string) aclCheck {
	var ev []string
	yes, no := 0, 0
	for _, c := range members {
		ev = append(ev, c.ev...)
		switch c.m {
		case policy.Yes:
			yes++
		case policy.No:
			no++
		}
	}
	switch {
	case len(members) > 0 && yes == len(members):
		return aclCheck{policy.Yes, ev}
	case len(members) > 0 && no == len(members):
		return aclCheck{policy.No, ev}
	}
	return aclCheck{policy.Maybe, append(ev, "unknown:the network ACLs of "+what+" do not all decide the same way, and the plan does not say which subnet carries the path")}
}

// endpointACLs judges the ACLs between the source subnet and the subnets of an interface endpoint.
// The traffic is private: it goes to the endpoint's network interface, not to S3's public addresses.
func (ix *index) endpointACLs(source, epAddr string) aclCheck {
	var ep graph.Resource
	found := false
	for _, r := range ix.ifaceEPs {
		if r.Address == epAddr {
			ep, found = r, true
		}
	}
	if !found || len(ep.Subnets) == 0 {
		return aclCheck{policy.Maybe, []string{"unknown:the subnets of interface endpoint " + epAddr + " are not in the plan"}}
	}
	src, ok := ix.subnetBy[source]
	if !ok {
		return aclCheck{policy.Maybe, []string{"unknown:subnet " + source + " is not in the plan, so its network ACL cannot be found"}}
	}
	var members []aclCheck
	for _, id := range ep.Subnets {
		es, ok := ix.subnetBy[id]
		if !ok {
			members = append(members, aclCheck{policy.Maybe, []string{"unknown:endpoint subnet " + id + " is not in the plan"}})
			continue
		}
		members = append(members, ix.subnetPairACL(src, es))
	}
	return group(members, "interface endpoint "+epAddr)
}

// subnetPairACL judges a request from src to an interface endpoint in es: TCP 443 out of src and
// into es, and the reply back. Within one subnet no network ACL applies.
func (ix *index) subnetPairACL(src, es graph.Resource) aclCheck {
	if src.Address == es.Address {
		return aclCheck{policy.Yes, []string{"note:the interface endpoint is in the same subnet, so no network ACL applies"}}
	}
	sp, err1 := netip.ParsePrefix(src.CIDRBlock)
	ep, err2 := netip.ParsePrefix(es.CIDRBlock)
	if err1 != nil || err2 != nil {
		return aclCheck{policy.Maybe, []string{"unknown:the CIDR of subnet " + src.Address + " or " + es.Address + " is not in the plan, so its network ACL cannot be matched"}}
	}
	from := flow{reqDir: "egress", repDir: "ingress", reqLo: s3Port, reqHi: s3Port, repLo: ephemeralLow, repHi: ephemeralHigh,
		peer: prefixOverlap(ep), reqText: "outbound TCP 443 to the interface endpoint", repText: "the reply: inbound TCP to ports 1024-65535 from the interface endpoint", peerText: "the endpoint subnet's addresses"}
	to := flow{reqDir: "ingress", repDir: "egress", reqLo: s3Port, reqHi: s3Port, repLo: ephemeralLow, repHi: ephemeralHigh,
		peer: prefixOverlap(sp), reqText: "inbound TCP 443 from the workload subnet", repText: "the reply: outbound TCP to ports 1024-65535 to the workload subnet", peerText: "the workload subnet's addresses"}
	m1, ev1 := ix.subnetACLFlow(src.Address, from)
	m2, ev2 := ix.subnetACLFlow(es.Address, to)
	ev := append(ev1, ev2...)
	switch {
	case m1 == policy.No || m2 == policy.No:
		return aclCheck{policy.No, ev}
	case m1 == policy.Maybe || m2 == policy.Maybe:
		return aclCheck{policy.Maybe, ev}
	}
	return aclCheck{policy.Yes, ev}
}

// flow describes the traffic an ACL judges: a request in one direction and the reply in the other.
type flow struct {
	reqDir, repDir             string
	reqLo, reqHi               int
	repLo, repHi               int
	peer                       func(graph.ACLEntry) addrRelation
	reqText, repText, peerText string
}

// pathFlow is the traffic from a workload subnet to the service's public addresses: TCP 443 out, and
// the reply back on the ephemeral ports.
func (ix *index) pathFlow() flow {
	l := ix.svc.label
	return flow{reqDir: "egress", repDir: "ingress", reqLo: s3Port, reqHi: s3Port, repLo: ephemeralLow, repHi: ephemeralHigh,
		peer: s3Overlap, reqText: "outbound TCP 443 to " + l, repText: "the reply: inbound TCP to ports 1024-65535 from " + l, peerText: l + "'s addresses"}
}

// subnetACL judges one subnet's ACL for the service. Yes means both directions allow, No means one of them
// provably denies, Maybe means the plan does not state enough.
func (ix *index) subnetACL(subnetAddr string) (policy.Match, []string) {
	return ix.subnetACLFlow(subnetAddr, ix.pathFlow())
}

func (ix *index) subnetACLFlow(subnetAddr string, f flow) (policy.Match, []string) {
	sub, ok := ix.subnetBy[subnetAddr]
	if !ok {
		return policy.Maybe, []string{"unknown:subnet " + subnetAddr + " is not in the plan, so its network ACL cannot be found"}
	}
	acl, ok := ix.aclOf(sub)
	if !ok {
		return policy.Maybe, []string{"unknown:subnet " + sub.Address + " is not associated with a network ACL in the plan (the VPC default network ACL is not)"}
	}

	stated := map[string]bool{}
	for _, d := range acl.StatedDirections {
		stated[d] = true
	}
	var ev []string
	for _, dir := range []string{"egress", "ingress"} {
		if !stated[dir] {
			return policy.Maybe, []string{"unknown:network ACL " + acl.Address + " does not state the " + dir + " direction"}
		}
	}
	for _, e := range acl.Entries {
		if e.Partial {
			return policy.Maybe, []string{"unknown:network ACL " + acl.Address + " has " + e.Direction + " " + describeEntry(e) + " that the plan does not fully state"}
		}
	}

	req, reqEv := judge(acl, f.reqDir, f.reqLo, f.reqHi, f.peer)
	rep, repEv := judge(acl, f.repDir, f.repLo, f.repHi, f.peer)
	ev = append(ev, reqEv, repEv)
	switch {
	case req == policy.No:
		return policy.No, append(ev, "blocked:network ACL "+acl.Address+" does not allow "+f.reqText)
	case rep == policy.No:
		return policy.No, append(ev, "blocked:network ACL "+acl.Address+" does not allow "+f.repText)
	case req == policy.Maybe || rep == policy.Maybe:
		return policy.Maybe, append(ev, "unknown:network ACL "+acl.Address+" has a rule that cannot be matched to "+f.peerText+" or ports")
	}
	return policy.Yes, ev
}

func (ix *index) aclOf(sub graph.Resource) (graph.Resource, bool) {
	for _, a := range ix.acls {
		for _, s := range a.Subnets {
			if s == sub.ID || s == sub.Address {
				return a, true
			}
		}
	}
	return graph.Resource{}, false
}

// judge applies the entries of one direction, in rule number order, to TCP traffic on ports
// lo..hi to or from the peer addresses. The first entry that could match decides.
func judge(acl graph.Resource, direction string, lo, hi int, peer func(graph.ACLEntry) addrRelation) (policy.Match, string) {
	var entries []graph.ACLEntry
	for _, e := range acl.Entries {
		if e.Direction == direction {
			entries = append(entries, e)
		}
	}
	sort.SliceStable(entries, func(i, j int) bool { return *entries[i].RuleNumber < *entries[j].RuleNumber })

	label := "network-acl:" + acl.Address + " (" + direction
	for _, e := range entries {
		if !matchesProtocol(e.Protocol) {
			continue
		}
		covers, overlaps := portsCover(e, lo, hi)
		if !overlaps {
			continue
		}
		addr := peer(e)
		if addr == noOverlap {
			continue // its CIDR cannot contain S3's public addresses
		}
		desc := fmt.Sprintf("%s rule %d %s)", label, *e.RuleNumber, e.Action)
		if addr == mayOverlap || !covers {
			return policy.Maybe, label + " rule " + fmt.Sprint(*e.RuleNumber) + " may match; unknown)"
		}
		if e.Action == "allow" {
			return policy.Yes, desc
		}
		return policy.No, desc
	}
	return policy.No, label + " implicit deny)"
}

func matchesProtocol(p string) bool { return p == "tcp" || p == "-1" }

// portsCover reports whether the entry's ports cover all of lo..hi, and whether they overlap it.
func portsCover(e graph.ACLEntry, lo, hi int) (covers, overlaps bool) {
	if e.Protocol == "-1" {
		return true, true
	}
	if e.FromPort == nil || e.ToPort == nil {
		return false, false
	}
	from, to := *e.FromPort, *e.ToPort
	overlaps = from <= hi && to >= lo
	covers = from <= lo && to >= hi
	return covers, overlaps
}

type addrRelation int

const (
	noOverlap addrRelation = iota
	mayOverlap
	coversS3
)

// s3Overlap says how an entry's CIDR relates to S3's public IPv4 addresses. 0.0.0.0/0 covers them,
// private address space cannot contain them, and any other public range may or may not.
func s3Overlap(e graph.ACLEntry) addrRelation {
	if e.CIDRBlock == "" {
		return noOverlap // an IPv6 entry: S3's IPv4 endpoints are not addressed by it
	}
	p, err := netip.ParsePrefix(e.CIDRBlock)
	if err != nil {
		return mayOverlap
	}
	if p.Addr().Is6() {
		return noOverlap
	}
	if p.Bits() == 0 {
		return coversS3
	}
	if privateDestination(e.CIDRBlock) {
		return noOverlap
	}
	return mayOverlap
}

// prefixOverlap relates an entry's CIDR to a subnet's: an entry that contains the subnet covers it,
// a disjoint one cannot match it, and one that covers only part of it may match.
func prefixOverlap(p netip.Prefix) func(graph.ACLEntry) addrRelation {
	return func(e graph.ACLEntry) addrRelation {
		if e.CIDRBlock == "" {
			return noOverlap
		}
		ep, err := netip.ParsePrefix(e.CIDRBlock)
		if err != nil {
			return mayOverlap
		}
		switch {
		case ep.Bits() <= p.Bits() && ep.Contains(p.Addr()):
			return coversS3
		case ep.Overlaps(p):
			return mayOverlap
		}
		return noOverlap
	}
}

func describeEntry(e graph.ACLEntry) string {
	if e.RuleNumber != nil {
		return fmt.Sprintf("rule %d", *e.RuleNumber)
	}
	return "an entry without a rule number"
}
