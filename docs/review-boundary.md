# Review boundary

A Terraform plan can carry secrets, and a review people trust must run without an account. v1 holds these limits:

- **No cloud access.** The binary has no AWS SDK and makes no network call.
- **Graph contents.** The graph stores resource addresses, ARNs, policy documents, security group rules, and routes.
- **Secret scrubbing.** Values that look like a private key or an access-key id are dropped before the graph is written. The verdict never contains them.
- **No raw plan in output.** The raw plan is not copied into the verdict.
- **SCP is a local file.** The SCP file is read from a local path the user passes. The tool does not fetch it.
- **No live account read in the default build.** The default binary has no AWS SDK and makes no network call. Reading a live account is an opt-in, separate build, `sightline-live`, that sends resource ids and managed policy ARNs from the plan to the AWS API with read-only calls, only when `--live` is given. The plan file is never uploaded. See the README.
