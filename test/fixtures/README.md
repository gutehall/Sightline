# Plan fixtures

Terraform plan JSON, trimmed to the v1 resource types plus one skipped type (`aws_cloudwatch_log_group`) in `passing/`.
Policies are JSON strings, as in a real plan. No account, no network.

Trimming: `aws_subnet.after.route_table_id` stands in for `aws_route_table_association`, which is outside the v1 set.

| Fixture | Shape | Expected verdict |
|---------|-------|------------------|
| `passing/` | Private subnet, gateway endpoint route to S3, role allowed `s3:GetObject`, bucket policy names only that role, SCP that denies only `s3:DeleteBucket` | role `allow`, subnet to S3 `reachable`, no public or cross-account path |
| `failing/` | Route `0.0.0.0/0` to an internet gateway, bucket policy allows account `222222222222` `s3:GetObject` | cross-account `allow`, internet route present |

The Go loader turns each plan into the graph. `test/golden/*.graph.json` are its checked-in output: `go test ./internal/loader` compares against them, and `npm test` validates them against the schema. Regenerate with `go test ./internal/loader -update`.

## CloudFormation

`cloudformation/{passing,failing}/` hold a JSON template and a `describe-change-set` style change set of the same shapes as the Terraform fixtures. The change set gives each resource's action, the template gives its properties. The loader tests check that they produce the same graph facts as the Terraform fixtures (`TestCloudFormationGivesTheSameFactsAsTerraform`). Golden graphs are `test/golden/cfn-*.graph.json`; they are loaded with account `111111111111` and region `eu-north-1`.

## CDK

`cdk/passing/` is a checked-in `cdk synth` output: `manifest.json` plus the stack template, with CDK-style hashed logical ids, the `CDKMetadata` resource, and a `BootstrapVersion` parameter. Synth is never run. `TestCDKGivesTheSameFactsAsTheChangeSet` checks it against the CloudFormation passing fixture. Golden graph: `test/golden/cdk-passing.graph.json`.

## Boundary and SCP

- `boundary/plan.json`: the passing plan with a permissions boundary on the app role that allows only `s3:PutObject`. GetObject is denied by the boundary layer.
- `scp/deny-get-object.json`: an SCP that denies `s3:GetObject`. Loaded with `loader.LoadSCP` and set on the graph's `scp`, it turns the passing fixture into a deny decided by the SCP layer.
- `passing/scp.json`: an SCP that does not deny the call; the passing fixture still allows.

Evidence entries are `<layer>:<sid or policy address>`, with layers `identity`, `bucket`, `boundary`, `scp`. A role finding with no SCP file carries `scp:not-applied`.

## Network path

- `passing/`: the private subnet reaches S3 through the gateway endpoint route. Reachable.
- `noroute/`: a subnet and route table with no routes. Unreachable; the evidence ends in `missing:...`.
- `nat/`: a private subnet whose default route goes to a NAT gateway in a public subnet that routes to an internet gateway. Reachable. The public subnet itself is unknown: a public IP for the workload is not modeled.
- `failing/`: the private route table's default route goes straight to an internet gateway. Unknown, not reachable.

Golden verdicts are `test/golden/path-*.verdict.json`.

## Unmodeled hops

- `nacl/`: the passing plan plus a network ACL. The reachable path becomes unknown and the evidence names the ACL.
- `tgw/`: the default route goes to a Transit Gateway. Unknown.
- `firewall/`: the default route goes to a `vpce-` endpoint that is not a gateway endpoint in the plan (a firewall or interface endpoint). Unknown.

`Finding.Proves(result)` is what a rule that requires a proof calls; unknown never proves anything.

## Transit Gateway

`tgw-egress/`: a spoke subnet whose default route goes to a Transit Gateway. The spoke attachment is associated with a Transit Gateway route table whose default route goes to an egress VPC attachment, whose subnet routes to a NAT gateway and then an internet gateway. Reachable. The evidence lists every hop. `tgw/` (a route to a Transit Gateway that is not in the plan) stays unknown.

## Interface endpoints and PrivateLink

- `interface-endpoint/`: no route to S3, but an S3 interface endpoint in the same VPC with a security group that allows TCP 443 from the VPC. Reachable; the evidence names the endpoint, its subnet, and the security group rule.
- `privatelink/`: a PrivateLink endpoint to a service the plan does not describe. The subnet would otherwise be unreachable; it is unknown because the service could proxy S3.

## v2

`v2/` holds the fixtures for the data plane and network ACLs. They are data: the v2 loader and engines are built against them.

| Path | What it is |
|------|------------|
| `v2/passing/plan.json`, `v2/failing/plan.json` | The v1 passing and failing plans plus a KMS key (with an alias), a secret, a DynamoDB table, their policies, an identity policy for the data actions, and a fully stated network ACL. Passing: the key policy delegates to IAM, the secret has no resource policy, the table policy names only the app role. Failing: another account can `kms:Decrypt`, anyone can read the secret, another account can read the table |
| `v2/cloudformation/{passing,failing}/` | The same shapes as a template and a change set (every resource is an Add) |
| `v2/cdk/{passing,failing}/` | The same shapes as a checked-in synth directory, with hashed logical ids and `AWS::CDK::Metadata` |
| `v2/acl-allow/` | A fully stated network ACL that allows outbound TCP 443 and inbound ephemeral ports |
| `v2/acl-deny/` | A fully stated ACL where a deny with a lower rule number than a matching allow decides first |
| `v2/acl-partial/` | An ACL the plan does not fully state: outbound only, inbound never mentioned |
| `rules/architect-v2.json` | The v1 rules plus `kms:Decrypt`, `secretsmanager:GetSecretValue`, and `dynamodb:GetItem` rules |

Every key, secret, and table carries the AWS documentation example access key as a tag so the loader has secret-shaped values to drop. It is not a real credential. The files were generated once and are checked in; nothing is generated or fetched at test time.

Golden graphs for these are `test/golden/v2-*.graph.json` (Terraform), `v2-cfn-*` (change set plus template, loaded with account `111111111111` and region `eu-north-1`), and `v2-cdk-*`. The loader tests check that the three inputs give the same graph facts for each shape.

### Session policy and resource control policy files

- `session/deny-data.json`: a session policy that denies `kms:Decrypt`, `secretsmanager:GetSecretValue`, and `dynamodb:GetItem`. It has no Allow, so a session policy that must also allow denies the rest.
- `session/allow-data.json`: a session policy that allows the data actions and `s3:GetObject`.
- `rcp/deny-data.json`: a resource control policy that denies the same three actions for any principal. It denies outsiders as well as roles, since an RCP is a resource perimeter.

They are read with `loader.LoadSessionPolicy` and `loader.LoadResourceControlPolicy`, passed to the identity engine as options, and never fetched.

### Network ACL verdicts

`path-v2-acl-allow` is reachable (the evidence lists the egress and ingress rules that allowed it), `path-v2-acl-deny` is unreachable (a deny with a lower rule number decides first, and the evidence ends in `blocked:`), and `path-v2-acl-partial` is unknown (the plan never states the inbound direction). The v1 `nacl` fixture, whose ACL states neither direction, stays unknown.
