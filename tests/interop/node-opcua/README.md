# node-opcua push test server

An OPC UA server with push certificate management (OPC 10000-12) on [node-opcua](https://github.com/node-opcua/node-opcua). The end-to-end tests use it as a second device next to the .NET test server: it shares no code with the operator's OPC UA stack, so it shows where the two read the specification differently. The findings are in [docs/compatibility.md](../../../docs/compatibility.md).

It takes the same environment variables as `tests/OpcUaGdsPush.TestServer.App`:

| Variable | Meaning |
|---|---|
| `OPCUA_HOST_NAME` | Host name in the endpoint URL, the self-signed certificates and the CSRs. |
| `OPCUA_PORT` | TCP port, default 4840. |
| `OPCUA_ADMIN_PASSWORD` | Password of the user `admin`, which has the SecurityAdmin role. Required. |
| `OPCUA_PKI_ROOT` | PKI directory, default `/pki`. |
| `OPCUA_TRUSTED_CERTIFICATE_URLS`, `OPCUA_TRUSTED_CRL_URLS` | Space separated URLs of DER certificates and CRLs the server trusts before the first push. |

On start, it prints `BOOTSTRAP_FINGERPRINT <SHA-256>` for each of its self-signed certificates (RSA and NIST P-256).

Run it locally:

```sh
docker build -t opcua-gds-push-node-opcua -f Containerfile .
docker run --rm -p 4840:4840 -e OPCUA_HOST_NAME=localhost -e OPCUA_ADMIN_PASSWORD=change-me opcua-gds-push-node-opcua
```

Only SignAndEncrypt endpoints are offered, and anonymous access is off. ApplyChanges closes all secure channels after its response, which is the node-opcua default.
