# Sightline

Offline review of infrastructure plans. Sightline reads a Terraform plan, a CloudFormation change set, or a CDK synth directory and checks it against your architect rules.

- **Offline.** The default build makes no network call and has no AWS SDK. The opt-in live read is a separate build (see below). Two small pure-Go dependencies read YAML and check JSON Schema.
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
sightline review plan.json --rules rules.yaml --scp root.json --scp ou.json --scp account.json  # stack SCPs as layers (also --rcp)
sightline review plan.json --rules rules.yaml --session-policy app=app-session.json  # bind a session policy to one role
```

The verdict is printed to stdout as JSON: one finding per principal, action, and resource (S3 buckets, KMS keys, Secrets Manager secrets, DynamoDB tables), and one per subnet path, including any network ACL on it. Every role finding says which layers (SCP, session policy, resource control policy) were not applied. Secret-shaped values in the plan are dropped before anything is evaluated. Skipped resource types are listed by name and count on stderr. Nothing is written to disk.

## Live read (opt-in)

Some hops stay unknown because the plan does not contain the rest of the account: a managed policy attached by ARN, a subnet's VPC main route table, the gateways a route points at, the network ACL of an existing subnet, the CIDRs of a prefix list, the rules of an interface endpoint's security group, and the policy of an existing KMS key. The `sightline-live` build can read them. It is a separate binary and a separate release asset, so the default `sightline` binary can never make an AWS call.

```sh
sightline-live review plan.json --rules rules.yaml --live
```

- **Off unless you ask.** Without `--live`, `sightline-live` behaves exactly like `sightline` and makes no call. The default `sightline` refuses the flag.
- **`--live` sends resource ids to the AWS API.** It sends subnet, VPC, route table, gateway, endpoint, security group, and prefix list ids, KMS key ids, and managed policy ARNs, taken from the plan. **The plan file is still not uploaded**, and nothing else from it leaves the machine. Only well-formed ids are sent.
- **Read-only.** Seven operations, all get or describe: `GetPolicy`, `GetPolicyVersion`, `DescribeRouteTables`, `DescribeSubnets`, `DescribeInternetGateways`, `DescribeNatGateways`, `DescribeVpcEndpoints`. A guard refuses any other operation before it is sent.
- **Credentials** come from the standard AWS chain (environment, profile). A missing credential, a missing region, or a denied call leaves the hop unknown, and stderr names the gap (`live: could not resolve route table of subnet ...: access denied`). It never turns a result into reachable: the engines still have to prove the path from what the read found.
- What it reads is added to the graph and marked `live:` in the evidence. The plan's own statements are never changed.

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
      - uses: gutehall/Sightline@v0.3.0
        with:
          version: v0.3.0
          plan: infra/plan.json
          rules: infra/sightline-rules.yaml
```

Pin third-party actions to a full commit SHA, as above. Inputs: `version`, `plan`, `rules` (all required), and `scp`, `session-policy`, `rcp`, `template`, `account-id`, `region`, `token`, `live` (optional). `scp`, `session-policy`, and `rcp` take one value per line and pass one flag for each: several `scp` or `rcp` paths stack as layers (a Deny in any layer denies; a layer with an Allow must also allow), and `session-policy` takes a path for every role or `role=path` for one role. Without them the findings say the layer was not applied. Pass `token: ${{ github.token }}` only if the Sightline releases are not public; it is used to download the release and nothing else. The `exit-code` output holds the review's exit code. `live: "true"` installs the live build and runs with `--live`; it sends resource ids to the AWS API (see above) and uses the credentials already in the job's environment. Each failed rule is annotated on the pull request with its rule id, subject, action, resource, result, and evidence. Exit 1 and exit 2 both fail the check.

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | The plan and the rule file are valid and no rule fails |
| 1 | One or more rules fail. Unknown counts as a failure |
| 2 | The plan, the SCP file, or the rule file is missing, cannot be read, or fails validation; or a command that is not built yet |

Design decisions are in `docs/decisions/`. The review boundary is in `docs/review-boundary.md`.
