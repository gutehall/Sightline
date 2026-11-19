# 0006 — The network ACL hop

Status: decided

## Decision

A network ACL is stateless, so inbound and outbound are both required. A numbered rule the plan states allows or denies that direction. The first match by rule number wins. After the last rule the implicit deny applies.

A path through a subnet is proved by the ACL only when the plan states the whole ACL:

- The subnet is associated with an ACL in the plan. No association leaves the path unknown (the VPC default ACL is not in the plan).
- Both directions are stated. An ACL that states one direction only leaves the path unknown. An inbound or outbound list that is stated and empty is a stated deny-all.
- Every entry is fully stated: rule number, protocol, action, CIDR, and ports where the protocol has them. A partial entry leaves the path unknown.

What is checked for S3: outbound TCP 443 to S3's public addresses, and inbound TCP to the ephemeral ports 1024-65535 from them. A CIDR inside private address space cannot match S3's public addresses. A rule for any other public CIDR cannot be shown to cover them, so it leaves the path unknown. A rule that covers only part of the ephemeral range, and decides first, leaves the path unknown.

ACLs are applied to the subnets a path crosses: the source subnet, the NAT gateway's subnet on a NAT path, the subnets of each Transit Gateway attachment on a Transit Gateway path, and the subnets of the interface endpoint on an interface endpoint path. An ACL on a subnet the path does not enter changes nothing. The subnets of one attachment or endpoint are judged as a group, because the plan does not say which one carries the path: the group allows or blocks only when every subnet does. An interface endpoint is judged against the private addresses of the two subnets, not S3's public addresses. A subnet the plan does not name leaves the path unknown. A firewall path stays unknown when the plan has any ACL.

Unknown stays unknown: never reachable, never unreachable.

A plan with no ACL keeps the v1 verdict. An ACL resource the model does not read (for example a default network ACL) keeps the v1 rule: any such ACL makes a reachable path unknown.

## Why

v1 marks every path that crosses a network ACL as unknown. v2 can prove the hop only when the plan states the whole ACL.

## Consequences

- The graph schema adds `network_acl` nodes with their entries, associated subnets, and which directions the plan states. Separate entry and association resources are folded into the ACL.
- The path engine applies the rule above (the network ACL path issue).
