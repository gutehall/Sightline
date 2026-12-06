# Sightline

Sightline reviews infrastructure changes **before you apply them**. You give it a Terraform plan, a CloudFormation change set, or a CDK synth directory, and a short file of rules your architects care about. It tells you which rules the change breaks.

Examples of rules it can check:

- Only the `app` role may read the data bucket.
- No policy lets another AWS account into the bucket, key, secret, or table.
- Nothing in the plan lives outside `eu-north-1`.
- Private subnets can reach KMS and S3 without a route to the internet.

It runs **offline**, with no AWS credentials. The plan never leaves your machine.

## Quick start

**1. Install.** With Go 1.24 or newer, one line:

```sh
go install github.com/gutehall/Sightline/cmd/sightline@latest
```

That puts `sightline` in `$(go env GOPATH)/bin`, so make sure that folder is on your `PATH`, then run `sightline --help`.

No Go? Download an archive from the [latest release](https://github.com/gutehall/Sightline/releases/latest). Archives are published for Linux and macOS, on amd64 and arm64 (`sightline_<version>_<os>_<arch>.tar.gz`). Each archive contains the binary, the Apache 2.0 `LICENSE`, and `NOTICE`. Unpack it and put `sightline` on your `PATH`. The release also lists the SHA-256 sums in `checksums.txt`. The archives are the only way to get the opt-in `sightline-live` build (see the live read below).

**2. Write a rule file** (`rules.yaml`). An empty list is valid; a rule file is always required:

```yaml
version: 1
rules:
  - id: eu-only
    kind: allowed_regions
    regions: [eu-north-1]
  - id: no-cross-account
    kind: ban_cross_account_principal
    bucket: "myco-data-*"
  - id: only-app-reads
    kind: allow_principal_action
    principal: "arn:aws:iam::111111111111:role/app"
    action: s3:GetObject
    bucket: myco-data-prod
```

**3. Export your plan and run the review:**

```sh
terraform plan -out plan.out && terraform show -json plan.out > plan.json
sightline review plan.json --rules rules.yaml
```

The verdict is JSON on stdout. The exit code is what CI reads:

| Code | Meaning |
|------|---------|
| 0 | The input is valid and no rule fails |
| 1 | One or more rules fail. **Unknown counts as a failure** |
| 2 | The plan, a policy file, or the rule file is missing, unreadable, or invalid |

A rule passes only when Sightline can **prove** it holds. If the plan does not state enough to decide, the result is `unknown`, and the rule fails. Nothing is guessed in your favour.

## What you can review

| Input | Command |
|-------|---------|
| Terraform plan | `sightline review plan.json --rules rules.yaml` (from `terraform show -json`) |
| CloudFormation change set | `sightline review changeset.json --template template.yaml --rules rules.yaml` |
| CloudFormation template (new stack) | `sightline review template.yaml --rules rules.yaml` |
| CDK synth directory | `sightline review cdk.out --rules rules.yaml` |

A CloudFormation template may be JSON or YAML (`.yaml` or `.yml`), including `!Ref`, `!Sub`, `!GetAtt`, and the other short-form tags. A change set and a Terraform plan stay JSON, because `aws cloudformation describe-change-set` and `terraform show -json` emit JSON. The suffix is not checked. For CloudFormation and CDK, `--account-id` and `--region` fill `AWS::AccountId` and `AWS::Region`.

## Rules

| `kind` | Fields | Fails when |
|--------|--------|-----------|
| `allowed_regions` | `regions` | a resource sits outside the listed regions |
| `ban_cross_account_principal` | `bucket` and/or `resource` (optional) | a policy allows `*` or a principal outside the plan's accounts |
| `allow_principal_action` | `principal`, `action`, `bucket` or `resource` | a principal **other than** the one named is allowed the action |
| `no_public_path` | `bucket` or `resource` | the resource is reachable from a subnet with an internet route |
| `require_path` | `service`, `subnet` | a matching subnet is not proved to reach `s3`, `kms`, `secretsmanager`, or `dynamodb` |

Patterns are exact, or end in one `*`. `bucket` names an S3 bucket. `resource` names a KMS key (by alias or id), a secret, or a DynamoDB table. Details: `docs/decisions/0003-rule-file.md`.

## Reading the verdict

Each finding is one fact about the plan, with the evidence that decided it:

```json
{
  "id": "rule:no-cross-account:arn:aws:s3:::myco-data-prod",
  "kind": "rule",
  "subject": "bucket-policy",
  "action": "ban_cross_account_principal",
  "resource": "arn:aws:s3:::myco-data-prod",
  "result": "deny",
  "evidence": ["AllowOtherAccount:arn:aws:iam::222222222222:root"],
  "rule_id": "no-cross-account"
}
```

- `kind: rule` findings are your rules. Only these decide the exit code.
- `kind: identity` findings say whether a role may do an action on a bucket, key, secret, or table. Evidence names the layer that decided it (`identity`, `bucket`, `boundary`, `scp`, `session`, `rcp`).
- `kind: path` findings say whether a subnet reaches S3, KMS, Secrets Manager, or DynamoDB.
- `result` is one of `allow`, `deny`, `reachable`, `unreachable`, `unknown`.

Secret-shaped values in the plan (private keys, `AKIA` and `ASIA` key ids, Terraform sensitive values) are dropped before anything is judged and never appear in the verdict. Resource types Sightline does not model are listed on stderr by name and count.

## Output

The verdict goes to stdout. Nothing is written to disk.

| `--format` | Prints |
|------------|--------|
| `json` | the verdict as JSON (the default) |
| `summary` | a count line, then one `PASS` or `FAIL` line per rule |
| `sarif` | a SARIF 2.1.0 log, for code scanning |
| `html` | one HTML report |

`--only-rules` keeps the rule findings and drops the identity and path findings. The exit code does not change: only rule findings decide it.

`sightline validate --rules rules.yaml` checks the rule file and does not review a plan. Exit 0 means the file is valid. Exit 2 means it is missing or invalid.

## Policy layers

By default Sightline judges the role and resource policies in the plan. You can add account-level policy files from disk. It never fetches them.

```sh
# stacked SCP and RCP layers: repeat the flag, one file per layer
sightline review plan.json --rules rules.yaml --scp root.json --scp ou.json --scp account.json --rcp rcp.json

# a session policy for every role, or bound to one role by name or ARN
sightline review plan.json --rules rules.yaml --session-policy session.json
sightline review plan.json --rules rules.yaml --session-policy app=session.json
```

A Deny in any layer denies. A layer that holds an Allow must also allow. A layer you did not pass is reported as `scp:not-applied`, `session:not-applied`, or `rcp:not-applied` on every role finding. Details: `docs/decisions/0005-session-and-resource-control-policies.md` and `0008-stacked-policies-and-bound-session-policies.md`.

## Run it in GitHub Actions

The action installs a released binary by version, checks it against the release checksums, and runs the review. It never builds Sightline from the pull request branch, and it uses no cloud credentials. It runs on Linux and macOS runners, amd64 and arm64.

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
      - uses: gutehall/Sightline@v0.4.0
        with:
          version: v0.4.0
          plan: infra/plan.json
          rules: infra/sightline-rules.yaml
```

Pin third-party actions to a full commit SHA, as above.

| Input | |
|-------|---|
| `version`, `plan`, `rules` | required |
| `scp`, `rcp` | local policy files; several paths, one per line, stack as layers |
| `session-policy` | a path for every role, or `role=path` for one role; one value per line |
| `template`, `account-id`, `region` | for CloudFormation and CDK inputs |
| `token` | only if the Sightline releases are not public; used to download the release and nothing else |
| `live` | `"true"` installs the live build (see below) |

The `exit-code` output holds the review's exit code. Each failed rule is annotated on the pull request with its rule id, subject, action, resource, result, and evidence. Exit 1 and exit 2 both fail the check.

## Live read (opt-in)

Some answers are not in the plan: a managed policy attached by ARN, an existing subnet's route table or network ACL, a prefix list's CIDRs, an endpoint's security group, an existing KMS key's policy. Those stay `unknown`.

`sightline-live` is a **separate binary** that can read them from your account:

```sh
sightline-live review plan.json --rules rules.yaml --live
```

- **Off unless you ask.** Without `--live` it behaves exactly like `sightline` and makes no call. The default `sightline` binary has no AWS SDK and refuses the flag.
- **`--live` sends resource ids to the AWS API**: subnet, VPC, route table, gateway, endpoint, security group, and prefix list ids, KMS key ids, and managed policy ARNs from the plan. **The plan file is still not uploaded**, and nothing else from it leaves the machine. Only well-formed ids are sent.
- **Read-only.** Eleven get or describe operations; a guard refuses anything else before it is sent.
- **Credentials** come from the standard AWS chain. A missing credential or a denied call leaves the hop unknown and names the gap on stderr. It never turns a result into reachable.
- What it reads is added to the graph and marked `live:` in the evidence. The plan's own statements are never changed.

## What Sightline promises

- **Offline.** The default build makes no network call and has no AWS SDK. Two small pure-Go dependencies read YAML and check JSON Schema.
- **No upload and no credentials.** Nothing to configure, nothing read from your account.
- **Nothing written to disk.**
- **Unknown is never a pass.**

The full boundary is in `docs/review-boundary.md`. Design decisions are in `docs/decisions/`. What CI checks on every pull request is in `docs/acceptance.md`.

## Develop

```sh
go build -o sightline ./cmd/sightline
go test ./...                 # the default build
(cd live && go test ./...)    # the live build, against a local fake AWS
npm test                      # the JSON schemas and fixtures
```

## License and contributing

Sightline is licensed under the [Apache License 2.0](LICENSE). Copyright and third-party notices are in [NOTICE](NOTICE). To send a change, see [CONTRIBUTING.md](CONTRIBUTING.md). To report a vulnerability, see [SECURITY.md](SECURITY.md).
