# 0004 — v2 data actions

Status: decided

## Decision

| Service | Actions | Resource policy in the plan |
|---------|---------|-----------------------------|
| KMS | `kms:Decrypt`, `kms:Encrypt`, `kms:GenerateDataKey` | the key policy |
| Secrets Manager | `secretsmanager:GetSecretValue` | the secret's resource policy |
| DynamoDB | `dynamodb:GetItem`, `dynamodb:PutItem`, `dynamodb:DeleteItem`, `dynamodb:Query`, `dynamodb:Scan` | the table's resource policy |

Same `allow` and `deny` words as v1, same verdict order, one finding per principal, action, and resource.

- A resource with no policy in the plan uses the identity policy only, and the finding says the resource policy was absent (`<layer>:policy-absent`).
- A KMS key with no policy in the plan is not an allow. The plan does not state the key policy, so the result is `unknown`, with `key:policy-absent` as evidence.
- KMS grants are not read.

Out of this list: KMS grants, secret rotation, DynamoDB streams, RDS.

## How the resource policy applies

Evaluated the same way as a bucket policy: an explicit Deny in the resource policy denies, and a role needs an identity Allow. One difference follows how KMS works: a key policy statement that names the role directly (not just the account root) is enough on its own.

## Why

The identity engine and the rule file need one list of actions. A second list splits the verdict.

## Consequences

- The graph schema adds `kms_key`, `secret`, and `dynamodb_table` nodes with their policies.
- The rule file names these actions in `allow_principal_action`; there is no new rule kind. A rule names the resource with `resource` (a name pattern); `bucket` stays for S3.
- A different set requires updating the schema issue and the loader issue before they leave Backlog.
