# 0009 — Same-account direct resource policy allows

Status: decided

## Decision

For S3 buckets, Secrets Manager secrets, and DynamoDB tables in the same AWS account as a role, a resource-based policy statement that directly names the role (or `*`, as opposed to only the account root) grants the action without requiring an identity policy Allow on the role.

- Account root delegation (`arn:aws:iam::<account>:root`) still requires an identity policy Allow, because in AWS IAM it only delegates permission evaluation to the account's IAM policies.
- Cross-account requests still require both an identity policy Allow and a resource policy Allow.
- Explicit Denies and allow-list guardrails (permissions boundary, SCP, session policy, RCP) continue to apply as before.
- When the resource's account is not known (a Terraform plan carries none for a bucket), a direct grant leaves the finding `unknown`: it is neither provably same-account nor cross-account.
- A conditional direct resource policy Allow when the role has no identity Allow leaves the finding `unknown`, never `deny`.

## Why

Decision 0004 modeled direct grants only for KMS key policies and required an identity Allow for bucket, secret, and table policies. In AWS IAM, however, a same-account resource-based policy directly naming a role grants access even when the role has no identity policy. Evaluating that case as `deny` allowed `allow_principal_action` rules to pass falsely when an unauthorized role was granted access solely via a bucket, secret, or table policy.

## Consequences

- `internal/identity/engine.go` applies `resourceDirectAllow` to same-account bucket, secret, and table policies as well as KMS key policies.
- `TestMissingIdentityAllowDeniesEvenWithBucketAllow` in `internal/identity/engine_test.go` is updated to verify that account-root delegation still requires an identity Allow while a direct same-account role grant in a bucket policy allows access.
