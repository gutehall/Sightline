# 0006 — The network ACL hop

Status: decided

## Decision

A network ACL is stateless, so inbound and outbound are both required. A numbered rule the plan states allows or denies that direction. The first match by rule number wins. After the last rule the implicit deny applies.

A path through a subnet is proved by the ACL only when the plan states the whole ACL:

- The subnet is associated with an ACL in the plan. No association leaves the path unknown (the VPC default ACL is not in the plan).
- Both directions are stated. An ACL that states one direction only leaves the path unknown. An inbound or outbound list that is stated and empty is a stated deny-all.
- Every entry is fully stated: rule number, protocol, action, CIDR, and ports where the protocol has them. A partial entry leaves the path unknown.

What is checked for S3: outbound TCP 443 to S3's public addresses, and inbound TCP to the ephemeral ports 1024-65535 from them. A CIDR inside private address space cannot match S3's public addresses. A rule for any other public CIDR cannot be shown to cover them, so it leaves the path unknown. A rule that covers only part of the ephemeral range, and decides first, leaves the path unknown.

ACLs are applied to the source subnet, and to the NAT gateway's subnet on a NAT path. A path through a Transit Gateway, an interface endpoint, or a firewall stays unknown when the plan has any ACL, because the ACL is not evaluated on those hops.

Unknown stays unknown: never reachable, never unreachable.

A plan with no ACL keeps the v1 verdict. An ACL resource the model does not read (for example a default network ACL) keeps the v1 rule: any such ACL makes a reachable path unknown.

## Why

v1 marks every path that crosses a network ACL as unknown. v2 can prove the hop only when the plan states the whole ACL.

## Consequences

- The graph schema adds `network_acl` nodes with their entries, associated subnets, and which directions the plan states. Separate entry and association resources are folded into the ACL.
- The path engine applies the rule above (the network ACL path issue).
