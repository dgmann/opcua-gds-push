# Contributing

Thanks for your interest. Issues and pull requests are welcome.

## Before you start

- For larger changes, open an issue first, so that we can agree on the approach.
- Read [docs/spec.md](docs/spec.md) and the [ADRs](docs/adr). Behaviour that the specification describes should change together with the specification.
- Everything in the repository is written in English: code, comments, documentation, commit messages, issues and pull requests.

## Development

Use the dev container, or install the .NET SDK version from `global.json`.

```sh
dotnet build OpcUaGdsPush.slnx
dotnet test --solution OpcUaGdsPush.slnx
```

- Warnings are errors, and the analyzers run in the build.
- Package versions live in `Directory.Packages.props`. After changing dependencies, run `dotnet restore` and commit the updated `packages.lock.json` files; CI restores in locked mode.
- The core library and the testing package must not reference Kubernetes, the cert-manager signer or the operator. The build fails with `GDSPUSH001` if they do.
- The CRD in `deploy/crds` and the chart's CRD and RBAC rules are generated from the code. After changing the entity or the controller's RBAC attributes, run the operator tests with `OPCUA_GDS_PUSH_UPDATE_MANIFESTS=1` and commit the result.

## Tests

| Project | Needs |
|---|---|
| `Core.Tests`, `CertManager.Tests`, `Operator.Tests` | nothing |
| `Core.IntegrationTests`, `StackBehavior.Tests` | nothing; they start an OPC UA server in the test process |
| `CertManager.KindTests` | a kind cluster with cert-manager and `issuers.yaml`, `OPCUA_GDS_PUSH_KIND=1` |
| `Operator.E2ETests` | a kind cluster prepared by `tests/e2e/setup.sh`, `OPCUA_GDS_PUSH_E2E=1` |

Run the end-to-end tests locally:

```sh
kind create cluster --name opcua-gds-push
tests/e2e/build-images.sh
tests/e2e/setup.sh opcua-gds-push
OPCUA_GDS_PUSH_E2E=1 dotnet test --project tests/OpcUaGdsPush.Operator.E2ETests
```

`build-images.sh` needs docker or podman for the node-opcua test server. The end-to-end tests run the life cycle against the .NET test server and node-opcua, and ECC certificates against node-opcua; see [device compatibility](docs/compatibility.md).

With rootless podman, set `KIND_EXPERIMENTAL_PROVIDER=podman`.

## Pull requests

- One topic per pull request, with tests for new behaviour.
- Describe what changes and why; link the issue.
- CI must be green: build, tests, chart lint, the kind tests and the end-to-end tests.
- Updates of the OPC UA stack are reviewed by hand, because the stack behaviour tests pin behaviour the workflow relies on.

## Reporting security issues

See [SECURITY.md](SECURITY.md). Please do not open public issues for vulnerabilities.
