# 0003 — Architect rule file (DM3-882)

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

- The rule schema (DM3-885) and the rules issue use these four kinds.
- A different rule language requires updating both issues before they leave Backlog.
