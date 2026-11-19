# Security policy

## Reporting a vulnerability

Please report a vulnerability **privately**, using GitHub private vulnerability reporting:

1. Open the [Security tab](https://github.com/gutehall/Sightline/security) of this repository.
2. Choose **Report a vulnerability** and describe what you found.

Please do not open a public issue or pull request for a vulnerability.

A useful report says which version you ran, the input that triggers it (a plan, a change set, a template, or a rule file, with any secrets removed), what you expected, and what happened.

## What counts

Sightline reads plans and policy files offline, so the issues that matter most are:

- a secret that reaches the verdict, stderr, or the graph instead of being dropped;
- an `unknown` or a missing proof that is reported as a pass;
- the default `sightline` binary making a network call or linking an AWS SDK;
- the `sightline-live` build sending anything beyond the well-formed resource ids it documents, or making a call that is not a read;
- the GitHub Action running something other than the checksum-verified release binary.

The boundary Sightline promises is in [`docs/review-boundary.md`](docs/review-boundary.md).

## Supported versions

Fixes go into the latest release.
