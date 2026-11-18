# 0005 — Session policies and resource control policies

Status: decided

## Decision

Both are JSON files passed beside the plan, the same way as the SCP file. They are not read from an account.

- `--session-policy <file>`: a session policy. When given, the call must also be allowed by it, like a permissions boundary. An explicit Deny denies.
- `--rcp <file>`: a resource control policy. Each statement is applied. An explicit Deny denies. If the file has any Allow statement it is an allow-list and must Allow too; a file of Denies only is a deny-list. Same as the SCP.

Explicit deny wins in every layer. A statement the file does not contain is not invented.

No file means that layer was not applied, and every role finding says so: `session:not-applied`, `rcp:not-applied`. Evidence names the layer that decided the result: `session` or `rcp`, alongside `identity`, `bucket` (or `key`, `secret`, `table`), `boundary`, and `scp`.

Both layers apply to roles. They are applied after the permissions boundary and the SCP.

## Why

A role policy can allow a call that a session policy or a resource control policy still denies. v1 stops at the boundary and the SCP.

## Consequences

- `sightline review` takes `--session-policy` and `--rcp`.
- Because the not-applied markers are on every role finding, the v1 findings gain `session:not-applied` and `rcp:not-applied` when those files are absent. Their results and ids do not change.
- A different choice requires updating the identity issue before it leaves Backlog.
