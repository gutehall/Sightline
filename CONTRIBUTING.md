# Contributing

Thanks for helping. The build and test steps are in the **Develop** section of the [README](README.md#develop). Before you send a change, run all three:

```sh
go test ./...                 # the default build
(cd live && go test ./...)    # the live build, against a local fake AWS
npm test                      # the JSON schemas and fixtures
```

Also run `gofmt -l .`; CI fails if it prints anything.

## Sending a change

1. Fork the repository and make a branch.
2. Keep the change focused, with a test that fails without it.
3. Open a pull request that says what changed and why. CI runs the same checks as above.

The default `sightline` build must stay offline: no network call and no AWS SDK. Design decisions are in [`docs/decisions/`](docs/decisions/), so read the one that covers your change first.

To report a vulnerability, see [SECURITY.md](SECURITY.md). Do not open a public issue for one. See [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) for how to treat each other.
