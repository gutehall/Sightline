# 0008 — Stacked SCPs and RCPs, and a session policy bound to a role

Status: implemented. Supersedes the single-file parts of decision 0005.

## Decision

**Repeated `--scp` and `--rcp` files stack.** Each file is one layer of the hierarchy (root, OU, account). Today the last file wins and the others are dropped without a word.

- An explicit Deny in any layer denies.
- A layer that holds any Allow statement is an allow-list and must also allow. Allows intersect across layers.
- A layer of Denies only is a deny-list, as in decision 0005.
- Evidence names the layer: `scp:<n>:<sid>` and `rcp:<n>:<sid>`, with `<n>` counting from 1 in command-line order. With one file the evidence stays `scp:<sid>`, so existing findings do not move.
- With no file the layer is not applied, and `scp:not-applied` and `rcp:not-applied` stay.
- The review cannot know the supplied layers are the whole hierarchy. A result that depends on a layer the reviewer did not supply is not invented. The evidence says how many layers were applied.

**A session policy can name the role it binds to.** `--session-policy <role>=<file>`, where `<role>` is a role name or ARN in the graph. The flag can repeat, once per role.

- A bound policy applies to that role only. Other roles get `session:not-applied`.
- A bare `--session-policy <file>` keeps today's meaning, applying to every role, and the evidence says it is unbound.
- A role that is not in the graph is an invalid input and exits 2. A silent skip would hide a typo.
- Two files for the same role, or a bare file beside a bound one for the same role, exit 2.

## Why

A real account stacks SCPs, and an RCP is attached at the same levels. A session policy belongs to one assumed-role session. One file for every role either over-denies or under-denies. Keeping only the last file hides a layer the reviewer supplied, which is worse than either.

## Consequences

- Follow-up issue 1: stack `--scp` and `--rcp` in the CLI, the graph (`scp` becomes a list), the identity engine, the verdict evidence, and the schemas.
- Follow-up issue 2: bind session policies to roles in the CLI and the identity engine.
- The GitHub Action inputs `scp`, `session-policy`, and `rcp` then take several values, one per line. That belongs in issue 1 and issue 2.
- A bare `--session-policy <file>` adds no new evidence, so the verdicts that use it stay as they were. The decision's "the evidence says it is unbound" is not implemented: it would change those verdicts.
- Two bare session policy files, or one beside a binding, exit 2. The same role named by name and by ARN counts as one role.
