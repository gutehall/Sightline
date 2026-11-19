# 0007 — Paths to KMS, Secrets Manager, and DynamoDB

Status: decided

## Decision

Each subnet gets one path finding per service, next to the S3 one. The finding keeps the shape of the S3 path finding (decision 0002):

| Service | `action` | `resource` | `id` |
|---------|----------|------------|------|
| KMS | `reach-kms` | `kms` | `path:<subnet>:reach-kms:kms` |
| Secrets Manager | `reach-secretsmanager` | `secretsmanager` | `path:<subnet>:reach-secretsmanager:secretsmanager` |
| DynamoDB | `reach-dynamodb` | `dynamodb` | `path:<subnet>:reach-dynamodb:dynamodb` |

The verdict schema already allows these action names. The S3 finding is unchanged.

A subnet reaches a service when one of these is proved:

- an interface endpoint for that service, judged the same way as the S3 interface endpoint: in the subnet's VPC, a subnet in the plan, private DNS on, a full-access or proved policy, and a security group on it that allows TCP 443 from the subnet's CIDR;
- a gateway endpoint route for that service, where the service has gateway endpoints (DynamoDB). A custom endpoint policy is judged with the policy engine for the service's actions;
- a path to the public internet that the plan already proves: a NAT gateway whose subnet routes to an internet gateway, or a Transit Gateway path to one. The S3 gateway endpoint does not count: it serves S3 only.

Network ACLs are applied to the subnets the path crosses, as in decision 0006, with the service's public addresses in place of S3's.

Unreachable is proved only when no interface endpoint can serve the subnet and the routes have no path. A PrivateLink endpoint the plan does not describe, an endpoint whose VPC is not in the plan, or any fact the plan does not state leaves the path unknown. Unknown is never stored as reachable.

A rule can require a path with `require_path`: `{"id": "...", "kind": "require_path", "service": "kms", "subnet": "aws_subnet.private*"}`. It judges every matching subnet and passes only when the path is reachable. Unreachable and unknown both fail it. `no_public_path` stays on S3.

## Why

Identity already judges KMS, Secrets Manager, and DynamoDB. A private subnet with an S3 gateway endpoint and no KMS endpoint looked fine, because only the S3 path was checked.

## Consequences

- The review prints three more path findings per subnet. The exit codes are unchanged: only a failed rule finding fails the review.
- The golden review verdicts gain those findings. The S3 path findings do not move.
- No RDS, streams, or rotation.
