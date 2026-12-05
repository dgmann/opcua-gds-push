# opcua-gds-push

Certificate management for OPC UA servers in the GDS push model (OPC 10000-12), built on the OPC Foundation UA-.NETStandard stack 2.0.

The private key is created on the device and never leaves it: the device creates a CSR, a signer issues the certificate, and it is validated against the OPC UA rules before it is activated. Trust lists carry the CA certificates with their current CRLs. With [cert-manager](https://cert-manager.io) as the signer, any issuer that fulfils the issuer contract works, without backend-specific code. Certificates are short-lived and renewed automatically, so a device is locked out by no longer renewing it.

| Artefact | Kind | Purpose |
|---|---|---|
| `OpcUaGdsPush.Core` | NuGet package | Pushes certificates and trust lists to OPC UA servers through a pluggable signer. No Kubernetes dependency; embed it in your own applications and operators. |
| `OpcUaGdsPush.Testing` | NuGet package | Local test signer with an in-memory CA for development and tests. |
| `OpcUaGdsPush.CertManager` | NuGet package | Signer that issues certificates through cert-manager `CertificateRequest` resources. |
| `OpcUaGdsPush.Operator` | Container image, Helm chart | Kubernetes operator that manages `OpcUaServer` resources on top of the core library and the cert-manager signer. |

## Documentation

- [Operator guide](docs/operator.md): installation, the `OpcUaServer` resource, status, metrics and alerts, troubleshooting
- [Bootstrapping a device](docs/bootstrap.md): bringing a new or reset device under management
- [Using the library](docs/library.md): the core workflow in your own application
- [Device compatibility](docs/compatibility.md): tested servers and their quirks
- [Specification](docs/spec.md) and [decisions](docs/adr)
- [Releasing](docs/releasing.md)

## Status

Pre-release. Libraries, signer and operator are functional and tested:

- unit tests;
- integration tests against an in-process OPC UA server;
- signer tests against cert-manager in kind;
- end-to-end tests that install the operator with its Helm chart in kind and run the certificate life cycle against a test server, with cert-manager and OpenBao as PKI.

Tests against third-party devices are still open; push implementations differ between vendors. Packages, image and chart are not published yet.

## Development

```sh
dotnet build OpcUaGdsPush.slnx
dotnet test --solution OpcUaGdsPush.slnx
```

The repository contains a dev container with the .NET SDK, Docker, kubectl, Helm and kind. See [CONTRIBUTING.md](CONTRIBUTING.md) for the test setup, including the end-to-end tests.

## License

[MIT](LICENSE)
