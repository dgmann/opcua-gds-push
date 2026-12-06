# Using the library

`OpcUaGdsPush.Core` pushes application certificates and trust lists to OPC UA servers that implement the push model of OPC 10000-12 (`ServerConfiguration` with `CreateSigningRequest`, `UpdateCertificate`, the trust list file and `ApplyChanges`). It has no Kubernetes dependency. Signing is delegated to an `ICertificateSigner`:

| Package | Signer |
|---|---|
| `OpcUaGdsPush.Testing` | `LocalTestSigner`, an in-memory CA for development and tests |
| `OpcUaGdsPush.CertManager` | `CertManagerSigner`, issues certificates through cert-manager `CertificateRequest` resources |

Your own signer implements one method, `SignAsync(SigningRequest, CancellationToken)`, and returns the certificate and its issuer chain.

## Setup

```csharp
services.AddOpcUaGdsPush(o =>
{
    // Memory-backed directory for the per-session client PKI (the client key is written there).
    o.Sessions = o.Sessions with { WorkingDirectory = "/run/my-app/opcua" };
});

// The client certificate the application presents to the servers, with private key.
// Its issuer (and that issuer's CRL) must be trusted by the servers.
services.AddSingleton<IClientIdentityProvider>(new StaticClientIdentityProvider(
    new ClientIdentity(clientCertificateWithKey, "My Application")));

services.AddSingleton<ICertificateSigner>(sp => new CertManagerSigner(
    sp.GetRequiredService<IKubernetes>(),
    new CertManagerSignerOptions
    {
        Namespace = "plant",
        IssuerRef = new IssuerReference("opcua-ca", "ClusterIssuer"),
    }));
```

`AddOpcUaGdsPush` registers `IPushSessionFactory`, `CertificateRenewal`, `RenewalPolicy` and `ICrlSource` (`CdpCrlSource`).

## Renewing a certificate

```csharp
var target = new PushTarget
{
    EndpointUrl = new Uri("opc.tcp://press4.example.test:4840"),
    // A user that the server maps to the SecurityAdmin role.
    Credentials = new PushCredentials("admin", password),
    // How the server certificate is checked: CA certificates with their CRLs, and during
    // bootstrap the SHA-256 fingerprint of the server's self-signed certificate.
    ServerTrust = ServerTrust.Create([ca], [caCrl], pinnedFingerprints: [bootstrapFingerprint]),
};

var profile = new CertificateProfile
{
    CertificateType = CertificateType.RsaSha256,
    ApplicationUri = "urn:press4.example.test:vendor:press",
    Subject = "CN=Press 4, O=Example",
    DnsNames = ["press4.example.test"],
    Lifetime = TimeSpan.FromDays(30),
};

// The trust list the server should have: the CA with its current CRL.
var trustList = new TrustListBuilder()
    .AddTrustedCertificateAuthority(ca, await crlSource.GetCrlAsync(ca, cancellationToken))
    .Build();

using var result = await renewal.RenewAsync(target, profile, trustList, cancellationToken);
```

`RenewAsync` runs two transactions (see [ADR 0001](adr/0001-stack-2.0-push.md)):

1. Writes the trust list if it differs from the server's and applies it.
2. Opens a new session, lets the server create a key pair and CSR (`regeneratePrivateKey`), has the signer sign it, validates the certificate against the profile and the OPC UA rules, calls `UpdateCertificate` and `ApplyChanges`.
3. Opens a new session and checks that the server presents the new certificate.

The subject is sent to the device in the slash form of OPC 10000-12 (`CN=Press 4/O=Example`). It may use the attributes CN, O, OU, L, ST, C and DC, one value per RDN, without `/` or `=` in values; `RenewAsync` throws an `ArgumentException` for other subjects before it connects. Device quirks are listed in [device compatibility](compatibility.md).

Any error before `ApplyChanges` cancels the transaction, so the certificate on the device stays unchanged. Errors are `GdsPushException`s with a `GdsPushErrorKind`:

| Kind | Meaning |
|---|---|
| `Unreachable` | Connection failed or timed out. |
| `ServerUntrusted` | The server certificate is neither issued by a trusted CA nor pinned. |
| `AccessDenied` | Login rejected, or the user lacks the SecurityAdmin role. |
| `TransactionPending` | Another client has an open transaction on the server; retry later. |
| `SignerRejected`, `SignerTimeout` | The signer refused the request or did not answer in time. |
| `ValidationFailed` | The issued certificate violates the profile or the OPC UA rules; `ValidationFailures` lists why. |
| `TrustListTooLarge` | The trust list exceeds the server's `MaxTrustListSize`. |
| `CrlUnavailable` | No valid CRL could be fetched for a CA. |
| `ApplyFailed` | The server rejected `UpdateCertificate` or `ApplyChanges`. |

To update only the trust list, for example when a new CRL is published, call `UpdateTrustListAsync`.

## When to renew

`RenewalPolicy.Evaluate` is a pure function: from the validity of the current certificate, the earliest CRL `nextUpdate` and whether the profile changed, it returns whether a renewal or a trust list update is due and when to ask again. Defaults: renew after two thirds of the lifetime, refresh CRLs one day before their `nextUpdate`, but no earlier than four fifths into their validity, so CRLs that live a day or less are not due as soon as they are issued. Pass `TrustListUpdateResult.CrlThisUpdate` as `RenewalState.CrlThisUpdate` to get that limit.

## CRLs

`CdpCrlSource` fetches CRLs over HTTP and caches them until shortly before their `nextUpdate`: one day, or a fifth of their validity for short-lived CRLs. A CA publishes the URL of its own CRL in the certificates it issues, not in its own certificate. Register a certificate the CA issued, or the URL itself:

```csharp
crlSource.AddDistributionPoints(clientCertificate);           // learns the CDP of the client certificate's issuer
crlSource.AddDistributionPoints(ca.SubjectName, [crlUrl]);    // or configure it
```

A CRL is only used when the CA signed it.

## Diagnostics

The core reports through `ILogger`, an `ActivitySource` and a `Meter`, both named `OpcUaGdsPush` (`GdsPushDiagnostics.Name`): counters `opcua_gds_push.renewals` and `opcua_gds_push.trust_list_updates` by outcome and the histogram `opcua_gds_push.renewal.duration`. Keys and passwords are never logged.

## Testing your application

`OpcUaGdsPush.Testing` provides `LocalTestSigner`, a CA that signs every request like an issuer that fulfils the contract in the [specification](spec.md), optionally with a CRL. The repository's integration tests run the whole workflow against an in-process OPC UA server; see `tests/OpcUaGdsPush.Core.IntegrationTests`.
