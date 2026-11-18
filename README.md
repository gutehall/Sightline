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
sightline review plan.json --rules rules.yaml --session-policy session.json --rcp rcp.json  # and session / resource control policies
```

The verdict is printed to stdout as JSON: one finding per principal, action, and resource (S3 buckets, KMS keys, Secrets Manager secrets, DynamoDB tables), and one per subnet path, including any network ACL on it. Every role finding says which layers (SCP, session policy, resource control policy) were not applied. Secret-shaped values in the plan are dropped before anything is evaluated. Skipped resource types are listed by name and count on stderr. Nothing is written to disk.

## GitHub Action

Run the review on every pull request. The action installs a released binary by version and checks it against the release checksums; it never builds Sightline from the pull request branch. It uses no cloud credentials and no token of its own.

```yaml
name: Sightline review
on: pull_request

permissions:
  contents: read

jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
      - uses: gutehall/Sightline@v0.1.1
        with:
          version: v0.1.1
          plan: infra/plan.json
          rules: infra/sightline-rules.yaml
```

Pin third-party actions to a full commit SHA, as above. Inputs: `version`, `plan`, `rules` (all required), and `scp`, `template`, `account-id`, `region`, `token` (optional). Pass `token: ${{ github.token }}` only if the Sightline releases are not public; it is used to download the release and nothing else. The `exit-code` output holds the review's exit code. Exit 1 and exit 2 both fail the check.

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | The plan and the rule file are valid and no rule fails |
| 1 | One or more rules fail. Unknown counts as a failure |
| 2 | The plan, the SCP file, or the rule file is missing, cannot be read, or fails validation; or a command that is not built yet |

Design decisions are in `docs/decisions/`. The review boundary is in `docs/review-boundary.md`.
