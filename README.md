# opcua-gds-push

Certificate management for OPC UA servers in the GDS push model (OPC 10000-12), built on the OPC Foundation UA-.NETStandard stack 2.0.

- **Core library**: a .NET library without Kubernetes dependencies that pushes certificates and trust lists to OPC UA servers through a pluggable signer. It can be embedded in your own applications and operators.
- **cert-manager signer**: signs the servers' CSRs through cert-manager `CertificateRequest` resources.
- **Operator**: a Kubernetes operator that manages OPC UA servers declaratively on top of the core library and the cert-manager signer.

Status: specification only, no implementation yet. See [docs/spec.md](docs/spec.md).
