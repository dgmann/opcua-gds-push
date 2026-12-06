# Operator

The operator manages OPC UA servers declared as `OpcUaServer` resources. For each server it keeps the application certificate and the trust list current: it lets the device create a key pair and CSR, has cert-manager sign it, validates the result, activates it on the device and pushes the CA certificates with their current CRLs.

## Prerequisites

- A Kubernetes cluster with [cert-manager](https://cert-manager.io), Kubernetes 1.31 or later for the validation rules of the CRD. The end-to-end tests run against the Kubernetes version of the current kind release.
- An issuer that fulfils the issuer contract in the [specification](spec.md#implementation-decisions). In short: private CA, URI and DNS SANs from the CSR, OPC UA key usages and both extended key usages, and a CRL distribution point in the issued certificates that serves a current CRL over HTTP. The cert-manager Vault issuer with OpenBao or Vault PKI, and step-ca, fulfil it. The plain cert-manager `CA` issuer has no CRL and is only good for tests.
- ECC certificates need an ECDSA CA, RSA certificates an RSA CA: use one issuer per key family.
- The CA certificates as a PEM bundle in a ConfigMap or Secret in each namespace with `OpcUaServer` resources, for example distributed with [trust-manager](https://cert-manager.io/docs/trust/trust-manager/).

## Installation

```sh
helm install opcua-gds-push oci://ghcr.io/dgmann/charts/opcua-gds-push \
  --namespace opcua-gds-push --create-namespace \
  --set clientCertificate.issuerRef.name=opcua-ca
```

Until the first release, install from a checkout with `deploy/helm/opcua-gds-push` instead of the OCI reference. The chart installs:

- the `OpcUaServer` CRD;
- a ClusterRole with only the rights the operator needs (read `OpcUaServer`s and write their status, create and delete `CertificateRequest`s, read Secrets and ConfigMaps, write events, leader election leases);
- the operator Deployment: non-root, read-only root filesystem, the client key in a memory-backed volume, leader election for more than one replica;
- a cert-manager `Certificate` for the operator's own OPC UA client certificate (`clientCertificate.*` values, ApplicationUri `urn:opcua-gds-push:operator` by default). It is renewed by cert-manager and picked up without a restart;
- a metrics Service and, with `metrics.serviceMonitor.enabled=true`, a `ServiceMonitor`.

The devices must trust the issuer of the operator's client certificate. Issue it from the same CA as the device certificates: then the first push makes every device trust it, and the operator learns the CA's CRL URL from it.

## Declaring a server

```yaml
apiVersion: opcuagdspush.dgmann.github.io/v1alpha1
kind: OpcUaServer
metadata:
  name: press4
  namespace: plant
spec:
  endpointUrl: opc.tcp://press4.example.test:4840
  applicationUri: urn:press4.example.test:vendor:press
  certificate:
    type: RsaSha256            # or NistP256, NistP384
    subject: CN=Press 4, O=Example
    dnsNames: [press4.example.test]
    duration: 720h
    renewBefore: 240h
  issuerRef:
    name: opcua-ca
    kind: ClusterIssuer
  trustList:
    caBundleRef:
      kind: ConfigMap
      name: opcua-ca
      key: ca.crt
  credentialsSecretRef:
    name: press4-admin         # keys: username, password
  bootstrapFingerprints:
    - 3F:2A:...                # see the bootstrap runbook
```

| Field | Meaning |
|---|---|
| `endpointUrl` | Endpoint of the server. The operator connects with SignAndEncrypt only. |
| `applicationUri` | Must equal the ApplicationUri the server puts into its CSR. |
| `certificate.type` | `RsaSha256`, `NistP256` or `NistP384`. |
| `certificate.subject`, `dnsNames`, `ipAddresses` | Requested subject and SANs. The issued certificate must contain them. The subject may use the attributes CN, O, OU, L, ST, C and DC, one value per RDN, without `/` or `=` in values; it is sent to the device in the slash form of OPC 10000-12. See [device compatibility](compatibility.md). |
| `certificate.duration` | Lifetime, Go duration (`h`, `m`, `s`). Default `720h`. |
| `certificate.renewBefore` | Renew this long before expiry. Default: one third of the duration. |
| `issuerRef` | cert-manager issuer: `name`, `kind` (`Issuer` or `ClusterIssuer`, default `Issuer`), `group` (default `cert-manager.io`). |
| `trustList.caBundleRef` | PEM CA certificates, used for the trust list and to check the server certificate. |
| `trustList.additionalCertificatesRef` | Optional further PEM certificates the server should trust, for example other clients. |
| `trustList.crlDistributionPoints` | HTTP URLs of CRLs. Only needed for CAs that did not issue the operator's client certificate. |
| `trustList.crls` | Push CRLs. Default `true`; disable only with issuers without CRL in tests. |
| `credentialsSecretRef` | Secret with `username` and `password` of a user with the SecurityAdmin role. |
| `bootstrapFingerprints` | SHA-256 fingerprints of server certificates accepted before the server has one from the issuer. |
| `renewRequest` | Set to a new value, for example the current time, to renew now. |
| `disabled` | Stop managing the server. Its certificate stays and expires on its own. |

Changing the certificate fields or the issuer triggers a renewal. Changing the CA bundle, the additional certificates or a new CRL triggers a trust list update.

```sh
kubectl patch opcuaserver press4 -n plant --type merge -p "{\"spec\":{\"renewRequest\":\"$(date -u +%FT%TZ)\"}}"
```

## Status

```sh
$ kubectl get opcua -A
NAMESPACE   NAME     ENDPOINT                             READY   REASON   EXPIRES
plant       press4   opc.tcp://press4.example.test:4840   True    Ready    2027-01-04T11:01:27Z
```

`status.certificate` holds the serial number, SHA-256 fingerprint, issuer, validity and the time of the `ApplyChanges` that activated it. `status.trustList` holds the number of trusted certificates, the earliest CRL `nextUpdate` with the issue time of that CRL, and when the trust list was applied. Events record every issued certificate, trust list update and error.

| Condition | False means |
|---|---|
| `Reachable` | Connection, login or server certificate check failed, or another client holds a transaction. |
| `CertificateIssued` | Signing failed, or the issued certificate was refused. The previous certificate stays active. |
| `TrustListCurrent` | No valid CRL, or the trust list is too large for the device. |
| `Ready` | Any of the above, a configuration error, or `disabled`. |

The operator checks a healthy server again at the next renewal point or CRL refresh, at least every 12 hours. A CRL is refreshed one day before its `nextUpdate`, or after four fifths of its validity if it lives shorter than five days. If the CA has not published a newer CRL by then, the operator asks again after a tenth of the remaining validity, between one minute and one hour later. Configuration errors are retried after five minutes, other errors with exponential backoff from one minute up to one hour; a change to the resource triggers an immediate retry.

Changes of the referenced Secrets and ConfigMaps, such as a new CA in the bundle or new credentials, are picked up within about a minute: the operator reads their metadata periodically and reconciles the servers that refer to a changed object. It reads only the objects it is told about, with the `get` permission it already has; a watch would need `list` on Secrets, which allows reading all of them. With many distinct objects the check is limited to `referenceCheck.requestsPerSecond` (default 5), so a round takes longer instead of loading the API server: 1000 per-device credential Secrets are checked about every 3½ minutes. Objects shared by many servers, such as one CA bundle, are read once per round.

The API server rejects invalid resources when they are applied: durations that are not Go durations or where `renewBefore` is not shorter than `duration`, fingerprints that are not SHA-256, IP addresses, CRL URLs that are not HTTP(S).

## Troubleshooting

| Reason | What to check |
|---|---|
| `InvalidConfiguration` | The message names the missing Secret, ConfigMap or key, or the invalid value. |
| `Unreachable` | Endpoint URL, DNS, network policies, firewall. |
| `ServerUntrusted` | Before the first issuance: the bootstrap fingerprint. Afterwards: the CA bundle must contain the issuer of the device certificate. |
| `AccessDenied` | Credentials, and that the user is mapped to the SecurityAdmin role on the device. The device must trust the operator's client certificate, and know the CRL of its CA. |
| `TransactionPending` | Another client is configuring the device. Retried after one minute. |
| `SignerRejected` | `kubectl get certificaterequests -n <namespace>`: the request's conditions tell why the issuer or an approver refused it. |
| `ValidationFailed` | The issuer does not fulfil the contract; the message lists the violated rules, for example a missing `clientAuth` usage or URI SAN. |
| `CrlUnavailable` | The CRL URL is unknown (configure `trustList.crlDistributionPoints`) or not reachable from the operator. |
| `TrustListTooLarge` | Fewer CAs or additional certificates for this device. |

The operator logs at `Information` by default; set `logLevel=Debug` in the chart for more.

## Metrics

`/metrics` on port 8080 serves Prometheus metrics: the core's renewal counters and duration histogram, .NET runtime metrics, and per server (labels `namespace`, `name`). With more than one replica, only the leader reports per-server metrics; scrape every pod, as the ServiceMonitor of the chart does:

| Metric | Meaning |
|---|---|
| `opcua_gds_push_certificate_expiry_seconds` | Expiry of the active certificate, Unix time. |
| `opcua_gds_push_trust_list_crl_next_update_seconds` | Earliest `nextUpdate` of the pushed CRLs, Unix time. |
| `opcua_gds_push_server_ready` | 1 if certificate and trust list are current. |
| `opcua_gds_push_reconcile_failures_total` | Failed reconciliations by error kind (`kind`). |

Disabled servers are not reported, because their certificates are meant to expire.

```yaml
groups:
  - name: opcua-gds-push
    rules:
      - alert: OpcUaCertificateExpiresSoon
        expr: opcua_gds_push_certificate_expiry_seconds - time() < 7 * 86400
        for: 1h
        annotations:
          summary: "Certificate of {{ $labels.namespace }}/{{ $labels.name }} expires within 7 days"
      - alert: OpcUaCrlExpiresSoon
        expr: opcua_gds_push_trust_list_crl_next_update_seconds - time() < 12 * 3600
        for: 1h
        annotations:
          summary: "The CRL on {{ $labels.namespace }}/{{ $labels.name }} expires within 12 hours"
      - alert: OpcUaServerNotReady
        expr: opcua_gds_push_server_ready == 0
        for: 6h
        annotations:
          summary: "{{ $labels.namespace }}/{{ $labels.name }} has not been ready for 6 hours"
```

## Locking out a device

Set `disabled: true` or delete the resource. The operator stops renewing; the device certificate expires at the end of its lifetime, after which other devices reject it. Keep lifetimes short so that this happens soon. Revoking individual certificates is not supported (see the specification).
