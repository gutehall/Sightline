# 0002 — Verdict shape (DM3-881)

Status: decided

## Decision

One finding per principal, S3 action, and bucket, and one finding per path.

Fields:

| Field | Notes |
|-------|-------|
| `id` | Stable finding id |
| `kind` | `identity`, `path`, or `rule` |
| `subject` | Principal or path source |
| `action` | S3 action, or the path check |
| `resource` | Bucket or path target |
| `result` | `allow`, `deny`, `reachable`, `unreachable`, or `unknown` |
| `evidence` | Statement id, or the hop list |
| `rule_id` | Optional; set when `kind` is `rule` |

Findings are ordered by `kind`, then `subject`, then `resource`, then `action`, so a rerun diffs clean.

`unknown` is a proved gap. It is not an allow and it is not reachable.

## Why

Review, CI, and the acceptance fixture all print the same verdict. The fields have to be fixed before the engines write them.

## Consequences

- The verdict schema (DM3-885) uses these fields and result words.
- A different shape requires updating DM3-885 before it leaves Backlog.
