# 0003 — Architect rule file

Status: decided

## Decision

Rules live in a YAML or JSON file next to the plan. The tool never executes a shell command per rule.

- A missing rule file exits 2.
- An empty rule list exits 0 and still prints findings.

A rule is one of:

1. Allowed regions.
2. A named bucket that must not have a public path.
3. A ban on a cross-account principal in a bucket policy.
4. A principal pattern allowed to call a named S3 action on a bucket pattern.

Patterns are exact, or a single trailing wildcard.

A rule fails when a finding contradicts it. An `unknown` result fails a rule that required a proof.

## Why

The architect's rules are the product the engineer runs in CI. A shell command per rule is the small packet, and this review does not exec one.

## Consequences

- The rule schema and the rules issue use these four kinds.
- A different rule language requires updating both issues before they leave Backlog.

## Rule findings

A rule produces `rule` findings that carry the rule id. They use the verdict result words this way:

- `allow`: the rule holds and the review proved it.
- `deny`: a finding contradicts the rule.
- `unknown`: the rule required a proof the review could not give.

A rule passes only on `allow`. `deny` and `unknown` both fail it. Rule ids must be unique.

Rule file fields, by kind:

| Kind | Fields |
|------|--------|
| `allowed_regions` | `regions` |
| `no_public_path` | `bucket` (S3) or `resource` (a key, secret, or table; same judgment as a bucket) |
| `ban_cross_account_principal` | optional `bucket` (default: every bucket), optional `resource` (a key, secret, or table: judges its own policy) |
| `allow_principal_action` | `principal`, `action`, `bucket` |
| `require_path` | `service` (`s3`, `kms`, `secretsmanager`, or `dynamodb`), `subnet` (pattern): every matching subnet must be proved to reach the service (decision 0007) |
