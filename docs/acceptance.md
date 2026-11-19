# v1 acceptance

This is the gate for v1: one plan passes, one plan fails, and a broken file is not treated as a pass.

## What runs on every pull request

`internal/e2e` builds the real binary and runs it with a clean environment (no AWS credentials, no profile, no proxy):

- the passing fixture with the matching rule file exits 0
- the failing fixture exits 1 and names `no-public-data`, `no-cross-account`, and `app-reads`
- a plan that is not JSON exits 2, and so does a rule file that is missing, absent, or invalid
- the same failing shape as a CloudFormation change set, and as a checked-in CDK synth directory, also exits 1, with the same failed rules
- the binary links no AWS SDK, no `net/http`, no TLS, and no `net` package, so neither run can make an AWS call

`internal/action` runs the action's own scripts offline: exit 1 and exit 2 from `sightline` both fail the step, and a download whose checksum does not match is never unpacked.

## The live read

The default binary is unchanged by it: the module graph has no AWS SDK, and `internal/e2e` still checks the binary links no network package. The live build is its own module (`live/`), tested in CI by its own job:

- with the flag unset, the live build prints the same verdict and exits with the same code as the default build, on the v1 and v2 fixtures and on a bad input, with no credentials in the environment
- the default build refuses `--live` with exit 2
- with `--live` and no credentials, or a denied call, the hop stays unknown and the gap is named; it never becomes reachable
- every request that reaches the (local, fake) AWS API is one of eleven get or describe operations (the original seven, plus network ACLs, prefix list entries, security group rules, and KMS key policies); a write call is refused before it is sent

## The v2 gate

The same run, on the v2 fixtures (`test/fixtures/v2/`, with `rules/architect-v2.json`). The new data plane fails closed and v1 verdicts stay put:

- the passing v2 fixture exits 0, as a Terraform plan, a CloudFormation change set, and a CDK synth directory
- the failing v2 fixture exits 1 in all three and names `app-decrypts`, `app-reads-secret`, `app-reads-orders`, `no-public-data`, `no-cross-account`, and `app-reads`
- the passing v2 verdict allows `s3:GetObject`, `kms:Decrypt`, `secretsmanager:GetSecretValue`, and `dynamodb:GetItem` for the app role, and its reachable path names the network ACL
- a plan that is not JSON exits 2, and so does a session policy or resource control policy file that is missing or invalid
- the v1 passing fixture still exits 0 and the v1 failing fixture still exits 1
- no AWS call: the binary links no AWS SDK and no network package

## The fewer-false-unknowns gate

`internal/e2e/slice1_test.go` runs the real binary on plans built from the checked-in fixtures. A fact the plan states is no longer an unknown failure, and an unknown is never stored as an allow or as reachable:

- a Condition on a key in the closed set (`aws:PrincipalAccount`, `aws:SourceAccount`, `aws:RequestedRegion`, `aws:SourceVpc`, `aws:SourceVpce`) is decided from the graph: a false one does not apply, a proved Deny still wins, and a key outside the set leaves the result unknown, which fails the rule
- a network ACL on a subnet the path does not enter does not change a Transit Gateway path; a crossed subnet with no ACL in the plan leaves it unknown
- a custom gateway endpoint policy is allowed, denied, or left unknown by the policy engine
- a Terraform `after_sensitive` value and an `ASIA` key id are absent from the verdict and from stderr, and a required field that held one still exits 2
- the v1 and v2 passing fixtures still exit 0 and the failing fixtures still exit 1 (`TestV1VerdictsDidNotMove`, the v2 gate)
- no AWS call: the binary links no AWS SDK and no network package

## What needs a published release

The action installs a released binary by version, so its end-to-end check can only run once a release exists. `.github/workflows/acceptance.yml` does it:

- the passing fixture passes the check
- the failing fixture fails the check
- a failing CDK synth directory fails the check
- a plan that is not JSON fails the check
- the v2 passing fixture passes the check; the v2 failing fixture, its CDK synth directory, and its change set each fail it with exit 1 (these need a release that includes v2: they always run after a release, and by hand with `-f include-v2=true`)

It runs by itself after the `Release` workflow succeeds, and by hand for any released version:

```sh
git tag v0.1.0 && git push origin v0.1.0     # builds and publishes the binaries, then runs the acceptance workflow
gh workflow run Acceptance -f version=v0.1.0 # or run it for an existing release
```
