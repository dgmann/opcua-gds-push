---
title: OPC UA GDS Push with cert-manager – Spec
created: 2026-12-04
status: draft
tags: [opcua, gds, pki, cert-manager, kubernetes, operator, library]
---

<!-- Structure follows mattpocock/skills `to-spec` (MIT). No file paths, no code snippets. -->

## Problem Statement

OPC UA servers (PLCs, edge gateways, custom servers) need application instance certificates that match their `ApplicationUri`, are issued by a shared CA and are renewed in time. They also need a trust list with CA certificates and valid CRLs. Today this is done by hand or with self-signed certificates. That is tedious and error-prone per device, and nobody can tell which device got which certificate when. Expired certificates or missing CRLs only show up when connections fail.

A classic GDS ships its own CA. Certificate management is then tied to the GDS: key custody, policies and changing the backend all have to be solved there, even though cert-manager already offers an established interface for exactly that in Kubernetes.

Existing solutions also bundle the push workflow with their own application or product. Teams that already run their own applications or Kubernetes operators cannot reuse the push logic without adopting the whole product.

## Solution

The project consists of two parts in one repository:

1. **Core library**: a .NET library without any Kubernetes dependency. It implements the role of the **CertificateManager in the push model** (OPC 10000-12) on top of the OPC Foundation UA-.NETStandard stack 2.0. It connects as a client to a server's `ServerConfiguration` object, has the server create a CSR, hands the CSR to a pluggable signer, validates the result, writes certificate and trust list to the server and activates both with `ApplyChanges`. It can be embedded in any .NET application or existing operator.
2. **Operator**: a Kubernetes operator built on the core library. Each OPC UA server is a declarative resource in Git. The operator schedules renewals, uses cert-manager as the signer and reports state through the resource status, events and metrics.

Signing is an abstraction of the core. The cert-manager signer is a separate package that depends on the Kubernetes client but not on the operator, so existing operators can use core and signer without the operator. cert-manager itself decouples the project from the CA backend: any issuer that fulfils the issuer contract works. CRLs are fetched backend-neutrally from the CRL distribution points the CA writes into the certificates it issues. Instead of revocation, certificates are short-lived and renewed automatically: a device is locked out by no longer renewing its certificate.

## User Stories

### Core library

1. As a developer, I want to add the core library to my .NET application and push a certificate to an OPC UA server with a few calls, so that I don't have to implement the push workflow myself.
2. As a developer, I want the core library to have no Kubernetes dependency, so that I can use it in plain services, CLIs and on edge devices.
3. As a developer, I want to plug in my own signer (CSR in, certificate and issuer chain out), so that I can use any CA, also outside Kubernetes.
4. As a developer, I want a ready-made local test signer, so that I can try the workflow and write tests without a CA.
5. As a developer, I want to run the individual steps (create CSR, update certificate, update trust list, apply, cancel) on their own as well as the complete renewal, so that I can integrate them into my own process.
6. As a developer, I want the core library to keep no state of its own and to return a result describing what was applied, so that my application decides where and how state is persisted.
7. As a developer, I want a renewal policy that only decides whether a renewal is due, without a scheduler of its own, so that my application keeps control over timing.
8. As a developer, I want the validation of issued certificates as a standalone function, so that I can check certificates from other sources too.
9. As a developer, I want to read the current certificates and trust list of a server, so that I can detect drift and decide whether a push is necessary.
10. As a developer, I want logs, traces and metrics through the standard .NET abstractions, so that my application exports them with its own tooling.
11. As a developer, I want the core library to be published as NuGet packages with semantic versioning, so that I can depend on stable versions.

### cert-manager signer

12. As a developer of an existing .NET operator, I want to use the cert-manager signer together with the core library, so that my operator issues OPC UA certificates through cert-manager without the operator from this project.
13. As an operator of a cluster, I want the signer to create `CertificateRequest` resources with a configurable issuer reference, usages and duration, and to wait for them to be ready, so that cert-manager policies and approval apply.

### Operator: declaration and operation

14. As an operator of a cluster, I want to describe an OPC UA server as a Kubernetes resource (endpoint, ApplicationUri, certificate type, issuer, duration, trust list), so that certificate management runs through Git and Flux.
15. As an operator of a cluster, I want to see in the resource status which certificate is active (serial number, validity, issuer), when the last push succeeded and why an attempt failed, so that I can find errors without access to the device.
16. As an operator of a cluster, I want metrics on remaining lifetime, push success and errors per server, so that an alert fires before a certificate expires.
17. As an operator of a cluster, I want Kubernetes events for each step (CSR, signing, update, ApplyChanges), so that the process can be traced.
18. As an operator of a cluster, I want to trigger a push manually (by setting `spec.renewRequest` to a new value), so that I don't have to wait for the next renewal after replacing a device.
19. As an operator of a cluster, I want to install the operator with a Helm chart and a published container image, so that deployment is reproducible.

### Certificates

20. As an operator of a cluster, I want the private key to be created on the device and never leave it (CSR path with key regeneration), so that neither the operator nor the cluster stores device keys.
21. As an operator of a cluster, I want certificates to be renewed automatically before they expire (configurable, by default at two thirds of the lifetime), so that short lifetimes cause no extra work.
22. As an operator of a cluster, I want to choose RSA and ECC certificate types (RsaSha256, nistP256, nistP384) per server, so that older and newer devices are both covered.
23. As an operator of a cluster, I want every issued certificate to be checked against the OPC UA requirements before the push, so that a misconfigured issuer cannot make a device unusable.
24. As an operator of a cluster, I want to lock out a device by disabling or deleting its resource, so that it loses access once its short-lived certificate expires.

### Trust list

25. As an operator of a cluster, I want each server's trust list to contain the CA certificates of the configured issuers including their current CRLs, so that servers and clients validate each other.
26. As an operator of a cluster, I want to add further trusted certificates (peers, other CAs) per server, so that clients outside this PKI can be admitted.
27. As an operator of a cluster, I want CRLs to be reloaded regularly and pushed to the devices before their `nextUpdate`, so that no validation fails because of an expired CRL.

### Security

28. As an operator of a cluster, I want the operator to call push methods only over SignAndEncrypt with a user holding the SecurityAdmin role, with credentials from a Kubernetes Secret, so that no credentials live in the repository.
29. As an operator of a cluster, I want the operator's own client certificate to be issued and renewed by cert-manager as well, so that it needs no special handling.
30. As an operator of a cluster, I want to restrict through cert-manager policies (approver-policy) which ApplicationUris, names and durations may be signed, so that the operator cannot request arbitrary certificates.

### Onboarding

31. As an operator of a cluster, I want a documented bootstrap procedure for new devices (trust the operator certificate or its CA on the device together with the CA's CRL, create a SecurityAdmin user, confirm the server certificate on first contact by fingerprint), so that the first contact is traceable and secure.

## Implementation Decisions

**Stack and runtime**
- OPC Foundation UA-.NETStandard 2.0.x (stable line `release/2.0`, at 2.0.3 as of 2026-12-04) on .NET 10 (LTS). The 2.0 line is new; API changes in minor updates are to be expected. Dependencies are pinned and updated through Renovate with review.
- The core library uses the stack's push client (ServerPushConfigurationClient) and the new certificate abstractions (reference-counted `Certificate`, `CertificateIdentifier` as metadata only, dependency injection through `AddOpcUa`).

**Project structure**
- One repository, published artefacts with independent version numbers. Packages and namespaces use the prefix `OpcUaGdsPush` (the `Opc.Ua` prefix belongs to the OPC Foundation):
  - **Core** (NuGet package `OpcUaGdsPush.Core`): push workflow, signer abstraction, validation, CRL retrieval, trust list composition, renewal policy. Depends only on the OPC UA stack and the standard .NET abstractions for logging, DI, options and diagnostics. No Kubernetes, no Prometheus, no hosting framework.
  - **Testing** (NuGet package `OpcUaGdsPush.Testing`): local test signer with an in-memory CA for development and tests. Kept out of core so that production packages contain no test code.
  - **cert-manager signer** (NuGet package `OpcUaGdsPush.CertManager`): implements the signer abstraction with cert-manager `CertificateRequest` resources. Depends on core and the official Kubernetes client, not on the operator.
  - **Operator** (container image and Helm chart): CRD, reconcile loop, scheduling, status, events, metrics export. Uses core and the cert-manager signer like any other consumer and has no privileged access to their internals.
- The dependency direction is strictly operator → signer → core. Core and the testing package must never reference Kubernetes types. A build check fails the build when either of them resolves a Kubernetes or operator assembly, including transitive references.
- Consumers are .NET applications. Operators in other languages are not addressed by the library; they can run the operator from this project or a later standalone service.

**Core: scope and behaviour**
- The core is the **push CertificateManager**, an OPC UA client. A GDS server with a pull interface (directory, `StartSigningRequest`/`FinishRequest`) is not part of the first stage. It can be added later through the stack's GDS node manager factory, with an `ICertificateGroup` that delegates to the same signer abstraction.
- Stateless: every operation takes its input (endpoint, credentials, desired certificate profile, trust list content) and returns a result (applied certificate, issuer chain, trust list content, timestamps, warnings). Persistence is up to the consumer.
- No scheduler: the renewal policy is a pure decision based on the current certificate, the configured lifetime and the CRL `nextUpdate`. The consumer decides when to ask.
- Asynchronous API with cancellation throughout, matching the stack's async-only direction in 2.0.
- Errors are typed (unreachable, access denied, transaction pending, signer rejected, validation failed, apply failed) so that consumers can map them to their own retry and status logic.
- Observability through `ILogger`, `ActivitySource` and `Meter`. No key material and no credentials in logs or traces.

**Signer abstraction**
- Input: CSR, certificate type, requested subject, SANs (ApplicationUri, DNS names, IPs), usages, duration. Output: certificate and issuer chain.
- Implementations: the local test signer in the testing package (in-memory CA, for development and tests only, optionally with a CRL), the cert-manager signer as a separate package. Further signers (direct Vault, step-ca, EST) are possible as third-party packages without changes to core.

**Renewal workflow**

The server validates `UpdateCertificate` against its committed trust list and ignores the issuer certificates passed with the call (OPC 10000-12 §7.10.5). The trust list must therefore be applied before the certificate, in a separate transaction (see `docs/adr/0001-stack-2.0-push.md`).

1. Open a session to the server with SignAndEncrypt and a SecurityAdmin user.
2. Read the trust list. If it differs from the desired content (CA certificates, CRLs, additional entries), write it (Open/Write/CloseAndUpdate), call `ApplyChanges` and reconnect with a new session.
3. `CreateSigningRequest` with key regeneration and the requested subject.
4. Hand the CSR to the signer and wait for the result (timeout; a rejection aborts the workflow with a typed error).
5. Validate the result (see validation); on failure nothing is pushed and the staged CSR is cancelled.
6. `UpdateCertificate` with certificate and issuer chain.
7. `ApplyChanges`. The server then closes channels that use the old certificate.
8. Reconnect with a new session, check that the new certificate is active and return the result.
- Only one transaction per server at a time. On `Bad_TransactionPending` the core returns a typed error; the consumer retries with backoff. If a step before `ApplyChanges` fails, the core calls `CancelChanges`.
- A failure between the two transactions leaves a consistent state: the applied trust list accepts both the old and the new certificate.
- A CA rollover adds the new CA to the trust lists, keeping the old one, before the first certificate from the new CA is pushed.

**cert-manager signer**
- Creates one `CertificateRequest` per CSR with `issuerRef`, usages and duration, in a configurable namespace, and waits until it is ready or denied.
- Leaves cleanup to the consumer through an option: delete after completion or keep the last n requests per ApplicationUri for traceability. A request that is cancelled while pending is deleted.
- Requests carry the key usages and extended key usages the CSR asks for, because cert-manager refuses requests that differ from the CSR; a CSR without them gets the usages from the issuer contract (`content commitment` for nonRepudiation). Requests also carry the duration of the profile, the label `app.kubernetes.io/managed-by: opcua-gds-push`, a label with a hash of the ApplicationUri and the ApplicationUri as annotation, so that approver-policy and auditing can match them. An optional owner reference lets Kubernetes garbage-collect them with the owning resource.
- `Denied`, `InvalidRequest` and `Ready=False` with reason `Failed` end the signing with a typed rejection. The issuer chain is taken from `status.certificate` (certificates after the first) and `status.ca`, without duplicates.

**Issuer contract**
An issuer is suitable when it:
- carries over the URI SAN (`ApplicationUri`) and DNS and IP SANs from the CSR;
- sets the key usages `digitalSignature`, `nonRepudiation` (cert-manager: `content commitment`) and, for RSA, also `keyEncipherment` and `dataEncipherment`;
- sets the extended key usages `serverAuth` and `clientAuth`;
- is a private CA, not a public ACME CA;
- writes a CRL distribution point into the certificates it issues that serves a reachable, regularly renewed CRL over HTTP (OpenBao, Vault and step-ca do this);
- supports the key types in use (RSA 2048–4096, ECDSA P-256/P-384); ECC certificates must be signed with an ECDSA CA key and RSA certificates with an RSA CA key, as the OPC UA security profiles require, so each key family needs its own issuer. Brainpool curves are not supported because cert-manager (Go crypto) cannot handle them.
- The plain cert-manager `CA` issuer does not fulfil the contract (no CRL). It is good enough for development and tests without CRL checks, not for production.

**Validation before the push**
- Every issued certificate is checked: public key matches the CSR, URI SAN equals `ApplicationUri`, requested DNS names and IPs present, key usages and EKUs complete, subject DN not empty, chain complete up to a CA in the trust list, lifetime within limits, signature algorithm matches the certificate type.
- A violation stops the push and returns a typed error with the reason. The certificate currently on the device stays unchanged.

**CRL and revocation**
- CRLs are fetched over HTTP, cached and pushed again before their `nextUpdate` (with a margin). There is no backend-specific code. The CRL source is an abstraction in core, so consumers can supply CRLs differently.
- The URL of a CA's own CRL is in the CRL distribution point of the certificates the CA issued; the extension in a CA certificate points to the parent's CRL, and roots usually have none. The CRL source therefore learns the URLs from issued certificates: the operator's client certificate, which usually comes from the same CA, and every certificate it pushes. For other CAs, `trustList.crlDistributionPoints` configures them. A CRL is only used when the CA signed it.
- Revocation of individual device certificates is not supported. Instead, lifetimes are short (default 30 days, renewal after 20 days). Disabling or deleting the resource ends renewal. The trust lists of the other servers are not changed, because the certificate expires on its own.
- If the CRL cannot be fetched, the last pushed CRL stays valid until its `nextUpdate`; after that the operator alerts.

**Operator**
- Own CRD for OPC UA servers (namespaced) with endpoint URL, ApplicationUri, certificate type, subject, DNS names and IPs, issuer reference (cert-manager `Issuer`/`ClusterIssuer`), duration, renewal point, additional trust list entries, reference to the credentials Secret and a switch to disable it.
- Status: active certificate (serial number, `notBefore`/`notAfter`, fingerprint), time of the last successful `ApplyChanges`, trust list state (CRL `nextUpdate`) and conditions (`Ready`, `CertificateIssued`, `TrustListCurrent`, `Reachable`).
- The CRD is `OpcUaServer` in the group `opcuagdspush.dgmann.github.io`, version `v1alpha1`. Its schema is generated from the C# entity and checked in under `deploy/crds`; a test fails when they differ. The CA bundle for trust list and server validation comes from a ConfigMap or Secret (for example a trust-manager bundle); additional trusted certificates from a second one.
- Reconcile: load CA bundle, CRLs and credentials → evaluate the renewal policy (expiry, renewal point from `renewBefore`, CRL `nextUpdate`, changed profile hash, new `spec.renewRequest`) → renew with the two-transaction workflow, or only update the trust list when its content changed → write status, conditions and events → requeue at the next evaluation time (at least one minute, at most 12 hours).
- Errors: a missing or invalid referenced object is reported as `InvalidConfiguration` and retried after five minutes. Typed core errors set the matching condition (`Reachable` for connection, login and server trust, `TrustListCurrent` for CRL and size problems, otherwise `CertificateIssued`) and are retried with exponential backoff from one minute up to one hour.
- No finalizer: CertificateRequests are owned by the resource and garbage-collected with it, and the device certificate expires on its own.
- Implemented in .NET with KubeOps so that operator and OPC UA stack run in one process. Reconciliation runs per resource, never twice in parallel, with leader election.
- Exports the core's metrics and its own per-server metrics in Prometheus format on `/metrics`: certificate expiry and earliest CRL `nextUpdate` as Unix time, readiness, and failed reconciliations by error kind, each labelled with namespace and name. Disabled servers are left out, because their certificates are meant to expire.
- Packaging: a chiseled, non-root container image built with the .NET SDK, and a Helm chart with the CRD, a ClusterRole generated from the controller's RBAC attributes (checked by a test), the Deployment with a read-only root filesystem and a memory-backed working directory for the client key, a metrics Service, an optional ServiceMonitor and the cert-manager `Certificate` for the operator's client identity.
- SecurityAdmin credentials per server live in a Kubernetes Secret (SOPS-encrypted in the GitOps repository) that the resource references.
- The operator's own client certificate is a cert-manager `Certificate` with the operator's ApplicationUri. The operator reads the `kubernetes.io/tls` Secret for every push session and picks up renewals without a restart.
- Server certificates are checked against the configured CA on connect. During bootstrap, a fingerprint stored in the resource is accepted instead.

**Licensing and publication**
- The repository will be public. The project is licensed under MIT, like the OPC Foundation UA-.NETStandard stack it builds on.
- All content in the repository is written in English.

## Testing Decisions

- Unit tests for the validation with valid and deliberately broken certificates (missing URI SAN, wrong usages, incomplete chain, empty DN, wrong curve) and for the renewal policy.
- Stack behaviour tests pin the push management behaviour of the OPC UA stack that the workflow relies on (ADR 0001). They run against a minimal test server built on the stack and fail when a stack update changes that behaviour.
- Core integration tests against the same test server with the local test signer, without Kubernetes: first issuance, renewal, trust list and CRL update, validation failure, concurrent transaction, connection loss between `UpdateCertificate` and `ApplyChanges`.
- Signer and operator integration tests in a short-lived cluster (kind) with cert-manager and an issuer that fulfils the contract (OpenBao in dev mode as PKI with CRL). The operator is installed with its Helm chart and drives the test server, running as a pod, through first issuance, metrics, manual and automatic renewal, a certificate without `clientAuth` that must be refused, a request the issuer rejects, disabling and deletion with garbage collection of the requests (`tests/e2e`). The life cycle also runs against node-opcua as an independent implementation, which additionally covers ECC certificates (see `docs/compatibility.md`). Tests with approver-policy follow.
- The build check `GDSPUSH001` ensures that core and the testing package do not reference Kubernetes, signer or operator assemblies, including transitive references.
- Interop tests against at least one real third-party device before production use, because push implementations differ in trust list limits, CSR support and behaviour after `ApplyChanges`.

## Out of Scope

- GDS pull interface, application directory and discovery (later stage).
- Revocation of individual certificates.
- Key generation by the core with transfer of the private key to the device (`UpdateCertificate` with private key) for devices without CSR support. Added only when a concrete device needs it.
- Brainpool and Curve25519/448 certificate types.
- Automatic onboarding according to OPC 10000-21.
- Distribution of certificates to OPC UA clients that have no `ServerConfiguration` object.
- Bindings for languages other than .NET.

## Further Notes

- Open decision: CA backend for production (Vault PKI or step-ca) and how it publishes CRLs.
- Open decision: target devices for the first interop test and whether they support push with CSR.
- Open: whether devices accept ECC certificates from an RSA CA or whether each curve type needs its own CA chain. To be verified against the target devices.
- Stack 2.0.3 binds GDS requests to the initiating client certificate. This only matters for the later pull interface.
