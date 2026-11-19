# Changelog

## v0.4.0 — 2026-11-19

### Features
- PR #43: Allow same-account direct resource policy grants, add SARIF/HTML output, and harden loaders
- PR #41: Go live: add the Apache-2.0 license, a security policy, and contribution notes

### Documentation
- PR #42: README: install with one go install line

### Changes
- PR #40: Withdraw v0.3.1: point the examples at v0.3.2 and fold its changes into the changelog

## v0.3.2 — 2026-11-19

### Bug Fixes
- PR #38: Fix the Action failing when a policy input is empty

### Features
- PR #37: Review a CloudFormation template written in YAML

### Documentation
- PR #36: README: lead with install, a first rule file, and a first run

### Chores
- PR #35: Add a changelog

### Also in this release
These changes were first tagged as v0.3.1, which was withdrawn before anyone downloaded it.

- PR #34: Stack repeated SCP and RCP files and bind a session policy to a role
- PR #33: Record the stacked policy and bound session policy decision
- PR #32: Fewer false unknowns: conditions, ACLs, endpoint policies, sensitive values, data-plane paths, live reads
- PR #31: README: use v0.3.0 in the workflow example
