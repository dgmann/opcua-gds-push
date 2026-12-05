# opcua-gds-push

Certificate management for OPC UA servers in the GDS push model (OPC 10000-12), built on the OPC Foundation UA-.NETStandard stack 2.0.

| Artefact | Kind | Purpose |
|---|---|---|
| `OpcUaGdsPush.Core` | NuGet package | Pushes certificates and trust lists to OPC UA servers through a pluggable signer. No Kubernetes dependency; embed it in your own applications and operators. |
| `OpcUaGdsPush.Testing` | NuGet package | Local test signer with an in-memory CA for development and tests. |
| `OpcUaGdsPush.CertManager` | NuGet package | Signer that issues certificates through cert-manager `CertificateRequest` resources. |
| `OpcUaGdsPush.Operator` | Container image, Helm chart | Kubernetes operator that manages OPC UA servers declaratively on top of the core library and the cert-manager signer. |

Status: under development. The core library is functional: push sessions, the two-transaction renewal workflow, certificate validation, renewal policy, trust list and CRL retrieval, tested against an in-process OPC UA server. The cert-manager signer is functional and tested against cert-manager in kind. The operator reconciles `OpcUaServer` resources (CRD in [deploy/crds](deploy/crds), example in [deploy/examples](deploy/examples)). The container image and the Helm chart in [deploy/helm](deploy/helm/opcua-gds-push) are built in CI but not published yet. End-to-end tests install the chart in kind and run the certificate life cycle against a test server with cert-manager and OpenBao ([tests/e2e](tests/e2e)). See [docs/spec.md](docs/spec.md) for the specification and [docs/adr](docs/adr) for decisions.

## Development

The repository contains a dev container with the .NET 10 SDK, Docker, kubectl, Helm and kind. Without the dev container you need the .NET SDK version from `global.json`.

```sh
dotnet build OpcUaGdsPush.slnx
dotnet test OpcUaGdsPush.slnx
```

- Package versions are managed centrally in `Directory.Packages.props`; lock files are committed and CI restores in locked mode.
- Versions come from git tags via MinVer, with one tag prefix per artefact: `core-v`, `certmanager-v`, `operator-v`.
- `OpcUaGdsPush.Core` and `OpcUaGdsPush.Testing` must not depend on Kubernetes. The build fails with `GDSPUSH001` if they do.

## License

[MIT](LICENSE)
