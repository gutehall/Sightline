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

## What needs a published release

The action installs a released binary by version, so its end-to-end check can only run once a release exists. `.github/workflows/acceptance.yml` does it:

- the passing fixture passes the check
- the failing fixture fails the check
- a failing CDK synth directory fails the check
- a plan that is not JSON fails the check

It runs by itself after the `Release` workflow succeeds, and by hand for any released version:

```sh
git tag v0.1.0 && git push origin v0.1.0     # builds and publishes the binaries, then runs the acceptance workflow
gh workflow run Acceptance -f version=v0.1.0 # or run it for an existing release
```
