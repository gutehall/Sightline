# 0001 — v1 resource set

Status: decided

## Decision

Three inputs, one graph:

- Terraform plan JSON
- CloudFormation change set
- CDK synth directory (the synthesized template, not a parse of the CDK app). A template for a new stack is treated as creates.

Supported resource types:

- S3 buckets and bucket policies
- IAM roles, identity policies, policy attachments
- Security groups and their rules
- Subnets, route tables, routes
- NAT gateways, internet gateways
- VPC gateway endpoints

An SCP is a JSON file beside the plan, not a resource discovered from an account.

A type outside this list is named and skipped. A plan that only changes skipped types can still be reviewed.

Out of v1: session policies, resource control policies, Transit Gateway, interface endpoints.

## Why

The loader, the identity engine, and the path engine all assume the same set of resource types. A second set splits the graph.

## Consequences

- The graph schema lists exactly these types.
- A different set requires updating the schema issue and the loader issue before they leave Backlog.

## Addendum: after v1

Two of the out-of-v1 items are now modeled, as later proofs on the same verdict:

- **Transit Gateway.** Nodes for the gateway, its VPC attachments, its route tables, and their routes. A default route to a Transit Gateway is followed to an egress VPC and on through a NAT gateway and an internet gateway. Peering, VPN, and Direct Connect attachments are still not modeled; if the plan has them, a path that depends on the Transit Gateway route table stays unknown.
- **Interface endpoints.** A node with its subnets, security groups, private DNS setting, and policy. An S3 interface endpoint proves a path when its security group allows TCP 443 from the subnet. A security group that names another security group or a prefix list as the source cannot be proved. A PrivateLink service the plan does not describe leaves an otherwise unreachable subnet unknown.

Session policies and resource control policies are still out.
