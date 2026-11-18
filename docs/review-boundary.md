# Review boundary (DM3-883)

A Terraform plan can carry secrets, and a review people trust must run without an account. v1 holds these limits:

- **No cloud access.** The binary has no AWS SDK and makes no network call.
- **Graph contents.** The graph stores resource addresses, ARNs, policy documents, security group rules, and routes.
- **Secret scrubbing.** Values that look like a private key or an access-key id are dropped before the graph is written. The verdict never contains them.
- **No raw plan in output.** The raw plan is not copied into the verdict.
- **SCP is a local file.** The SCP file is read from a local path the user passes. The tool does not fetch it.
- **No live account read.** Reading a live account is out of v1 and lives in the later project.
