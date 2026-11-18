# Sightline

Offline review of infrastructure plans. Sightline reads a Terraform plan, a CloudFormation change set, or a CDK synth directory and checks it against your architect rules.

- **Offline.** No network call, no AWS SDK. Two small pure-Go dependencies read YAML and check JSON Schema.
- **No upload.** The plan never leaves your machine.
- **No account credentials.** Nothing to configure, nothing read.

## Build and test

```sh
go build -o sightline ./cmd/sightline
./sightline --help
go test ./...
```

## Review

```sh
sightline review plan.json --rules rules.yaml               # a Terraform plan (terraform show -json); a rule file is required
sightline review changeset.json --template template.json --rules rules.yaml   # a CloudFormation change set and its template
sightline review cdk.out --rules rules.yaml                 # a CDK synth directory
sightline review plan.json --rules rules.yaml --scp scp.json  # also apply a local SCP file
```

The verdict is printed to stdout as JSON: one finding per principal, S3 action, and bucket, and one per subnet path. Secret-shaped values in the plan are dropped before anything is evaluated. Skipped resource types are listed by name and count on stderr. Nothing is written to disk.

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | The plan and the rule file are valid and no rule fails |
| 1 | One or more rules fail. Unknown counts as a failure |
| 2 | The plan, the SCP file, or the rule file is missing, cannot be read, or fails validation; or a command that is not built yet |

Design decisions are in `docs/decisions/`. The review boundary is in `docs/review-boundary.md`.
