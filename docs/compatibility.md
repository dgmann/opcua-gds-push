# Device compatibility

Push certificate management (OPC 10000-12, section 7.10) leaves room for interpretation, and servers implement different parts of it. This page lists the servers the end-to-end tests run against and what they showed. Reports about other devices are welcome as issues.

## Tested servers

| Server | Version | Certificate types | Tested in |
|---|---|---|---|
| Test server on the OPC Foundation UA-.NETStandard stack (`tests/OpcUaGdsPush.TestServer.App`) | Stack version of this repository | RsaSha256 | Core integration tests, end-to-end tests |
| [node-opcua](https://github.com/node-opcua/node-opcua) (`tests/interop/node-opcua`) | 2.190.0 | RsaSha256, NistP256 | End-to-end tests |

Both run the full life cycle in the end-to-end tests: first issuance with bootstrap fingerprints, trust list update, manual and automatic renewal, refused certificates and rejected requests.

## node-opcua

| Behaviour | Effect | Handling |
|---|---|---|
| The `subjectName` of CreateSigningRequest must use the slash form of OPC 10000-12 (`CN=a/O=b`). A comma separated DN is refused. | — | The library always sends the slash form. Subjects may therefore only use the attributes CN, O, OU, L, ST, C and DC, with one value per RDN and no `/` or `=` in values. Other subjects are a configuration error. |
| The CSR asks for the key usage `keyCertSign` (and, for ECC, `keyAgreement`) and for no extended key usages. cert-manager refuses CertificateRequests whose usages differ from the CSR. | — | The cert-manager signer copies the key usages and extended key usages from the CSR into the request. The issuer decides what the certificate gets (OpenBao adds serverAuth and clientAuth through `server_flag` and `client_flag`); the library checks that the OPC UA usages are present. An issuer that only signs what the request lists produces a certificate the library refuses. |
| GetCertificates derives the certificate type from the key: every RSA certificate is reported as `RsaMinApplicationCertificateType` (i=12559). | — | The installed certificate is verified by its bytes, not by its type. |
| UpdateCertificate stores the issuer chain under the issuers of the trust list. | The trust list read back contains the CA twice, as trusted and as issuer. | The comparison ignores issuer certificates and CRLs that are also trusted, so the trust list is not rewritten on every renewal. |
| CancelChanges is not bound (`BadInternalError`). | A failed transaction cannot be cancelled explicitly. | Already tolerated: the library logs it, and the server discards pending changes when the session closes. |
| ApplyChanges closes all secure channels after its response (`closeChannelsOnApplyChanges`). | — | The library verifies in a new session anyway. |
| CSR DNS names come from the server's host names. | DNS names configured in the `OpcUaServer` are not in the CSR unless the server knows them. | Configure the host names on the server (`alternateHostname`); the issued certificate only gets the SANs the CSR has, depending on the issuer. |
| ECC slots exist only when an ECC security policy is enabled. | Otherwise CreateSigningRequest for NistP256 answers `BadNotSupported`. | Enable `ECC_nistP256` on the server. |

### ECC certificates

An ECC application certificate must be signed with ECDSA, so it needs an ECDSA CA. When that CA did not issue the operator's client certificate, the library cannot learn the CRL URL from it: set `trustList.crlDistributionPoints` in the `OpcUaServer`. The end-to-end test `OperatorIssuesEccCertificates` uses an OpenBao PKI mount with an EC P-256 root for this.

## Other stacks

Checked from the source code, not tested yet:

- **open62541 1.5**: push management for RSA only, no GetCertificates and no CancelChanges, `MaxTrustListSize` is 0. The library would need a fallback that verifies the installed certificate through the server certificate of a new session.
- **S2OPC**: no transactions; ApplyChanges answers `BadNothingToDo`.
- **Eclipse Milo, python-opcua/asyncua, Rust opcua**: no server-side push certificate management.
