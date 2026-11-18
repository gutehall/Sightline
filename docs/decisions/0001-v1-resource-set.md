# 0001 — v1 resource set (DM3-880)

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

- The graph schema (DM3-885) lists exactly these types.
- A different set requires updating DM3-885 and the loader issue (DM3-887) before they leave Backlog.
