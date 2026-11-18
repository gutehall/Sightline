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
// subnets it crosses. evidence is the hop list; the subnets crossed are its "subnet:" entries.
//
// A path through a Transit Gateway or an interface endpoint stays unknown when the plan has any
// ACL, because the ACL is not evaluated on those hops.
func (ix *index) applyACLs(evidence []string) (string, []string) {
	for _, e := range evidence {
		switch {
		case strings.HasPrefix(e, "transit-gateway:"):
			return verdict.Unknown, append(evidence, "unknown:the plan has a network ACL, which is not evaluated on a Transit Gateway path")
		case strings.HasPrefix(e, "interface-endpoint:"):
			return verdict.Unknown, append(evidence, "unknown:the plan has a network ACL, which is not evaluated on an interface endpoint path")
		}
	}

	var crossed []string
	for _, e := range evidence {
		if strings.HasPrefix(e, "subnet:") {
			crossed = append(crossed, strings.TrimPrefix(e, "subnet:"))
		}
	}
	blocked, undecided := false, false
	out := append([]string{}, evidence...)
	for _, addr := range crossed {
		m, ev := ix.subnetACL(addr)
		out = append(out, ev...)
		switch m {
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

// subnetACL judges one subnet's ACL for S3. Yes means both directions allow, No means one of them
// provably denies, Maybe means the plan does not state enough.
func (ix *index) subnetACL(subnetAddr string) (policy.Match, []string) {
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

	out, outEv := judge(acl, "egress", s3Port, s3Port)
	in, inEv := judge(acl, "ingress", ephemeralLow, ephemeralHigh)
	ev = append(ev, outEv, inEv)
	switch {
	case out == policy.No:
		return policy.No, append(ev, "blocked:network ACL "+acl.Address+" does not allow outbound TCP 443 to S3")
	case in == policy.No:
		return policy.No, append(ev, "blocked:network ACL "+acl.Address+" does not allow the reply: inbound TCP to ports 1024-65535 from S3")
	case out == policy.Maybe || in == policy.Maybe:
		return policy.Maybe, append(ev, "unknown:network ACL "+acl.Address+" has a rule that cannot be matched to S3's addresses or ports")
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
// lo..hi to or from S3's public addresses. The first entry that could match decides.
func judge(acl graph.Resource, direction string, lo, hi int) (policy.Match, string) {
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
		addr := s3Overlap(e)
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

func describeEntry(e graph.ACLEntry) string {
	if e.RuleNumber != nil {
		return fmt.Sprintf("rule %d", *e.RuleNumber)
	}
	return "an entry without a rule number"
}
