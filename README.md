# Sightline

Offline review of infrastructure plans. Sightline reads a Terraform plan, a CloudFormation change set, or a CDK synth directory and checks it against your architect rules.

- **Offline.** No network call, no AWS SDK.
- **No upload.** The plan never leaves your machine.
- **No account credentials.** Nothing to configure, nothing read.

## Build and test

```sh
go build -o sightline ./cmd/sightline
./sightline --help
go test ./...
```

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | Review passed |
| 1 | Review failed |
| 2 | Usage or input error, or a command that is not built yet |

Design decisions are in `docs/decisions/`. The review boundary is in `docs/review-boundary.md`.
