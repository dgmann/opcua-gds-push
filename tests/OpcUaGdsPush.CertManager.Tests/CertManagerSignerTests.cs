using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using k8s.Models;
using OpcUaGdsPush.Testing;
using Xunit;

namespace OpcUaGdsPush.CertManager.Tests;

public sealed class CertManagerSignerTests : IDisposable
{
    private const string ApplicationUri = "urn:press4:opcua-server";

    private LocalTestSigner _ca = new();
    private readonly FakeCertManager _api = new();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>Bounds a signing call, so that a request that never completes fails the test instead of hanging it.</summary>
    private static CancellationToken Limited()
    {
        var timeout = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(15));
        return timeout.Token;
    }

    public void Dispose()
    {
        _ca.Dispose();
        _api.Dispose();
    }

    [Theory]
    [InlineData(CertificateType.RsaSha256)]
    [InlineData(CertificateType.NistP256)]
    public async Task IssuedCertificateFulfilsTheIssuerContract(CertificateType type)
    {
        // OPC UA ECC profiles need ECDSA signatures, so ECC certificates come from an ECC CA.
        _ca.Dispose();
        _ca = new LocalTestSigner(new LocalTestSignerOptions { CaKeyType = type });
        _api.OnRead = IssueWithLocalCa;
        using var signer = CreateSigner();
        var csr = CreateCsr(type);
        var profile = Profile(type);

        using var result = await signer.SignAsync(new SigningRequest(csr, profile), Limited());

        var validation = IssuedCertificateValidator.Validate(new IssuedCertificateCheck
        {
            Certificate = result.Certificate,
            IssuerChain = result.IssuerChain,
            Csr = csr,
            Profile = profile,
            TrustAnchors = [_ca.Certificate],
            Now = DateTimeOffset.UtcNow,
        });
        Assert.True(validation.IsValid, string.Join(Environment.NewLine, validation.Failures));
        Assert.Equal(_ca.Certificate.Thumbprint, Assert.Single(result.IssuerChain).Thumbprint);
    }

    [Fact]
    public async Task RequestCarriesIssuerUsagesDurationAndMetadata()
    {
        _api.OnRead = IssueWithLocalCa;
        var owner = new V1OwnerReference { ApiVersion = "opcuagdspush.dgmann.github.io/v1alpha1", Kind = "OpcUaServer", Name = "press4", Uid = "0b8e9d4e-0000-4000-8000-000000000001" };
        using var signer = CreateSigner(o => o with
        {
            IssuerRef = new IssuerReference("plant-ca", "ClusterIssuer"),
            Labels = new Dictionary<string, string> { ["team"] = "automation" },
            Owner = owner,
        });
        var csr = CreateCsr(CertificateType.RsaSha256);

        using var result = await signer.SignAsync(new SigningRequest(csr, Profile(CertificateType.RsaSha256)), Limited());

        var request = Assert.Single(_api.Requests.Values);
        var spec = request["spec"]!;
        Assert.Equal("plant-ca", spec["issuerRef"]!["name"]!.GetValue<string>());
        Assert.Equal("ClusterIssuer", spec["issuerRef"]!["kind"]!.GetValue<string>());
        Assert.Equal("cert-manager.io", spec["issuerRef"]!["group"]!.GetValue<string>());
        Assert.Equal("720h0m0s", spec["duration"]!.GetValue<string>());
        Assert.Equal(
            ["digital signature", "content commitment", "key encipherment", "data encipherment", "server auth", "client auth"],
            spec["usages"]!.AsArray().Select(u => u!.GetValue<string>()));
        Assert.Equal(csr, DecodeCsr(request));

        var metadata = request["metadata"]!;
        Assert.StartsWith("opcua-", metadata["name"]!.GetValue<string>(), StringComparison.Ordinal);
        Assert.Equal("opcua-gds-push", metadata["labels"]![CertManagerSigner.ManagedByLabel]!.GetValue<string>());
        Assert.Equal("automation", metadata["labels"]!["team"]!.GetValue<string>());
        Assert.Equal(ApplicationUri, metadata["annotations"]![CertManagerSigner.ApplicationUriAnnotation]!.GetValue<string>());
        Assert.Equal("press4", metadata["ownerReferences"]![0]!["name"]!.GetValue<string>());
    }

    [Fact]
    public void EccRequestsHaveNoEnciphermentUsages() =>
        Assert.Equal(
            ["digital signature", "content commitment", "server auth", "client auth"],
            CertManagerSigner.Usages(CertificateType.NistP384));

    [Fact]
    public void UsagesFollowTheKeyUsagesTheCsrAsksFor()
    {
        // node-opcua asks for keyCertSign; cert-manager refuses requests whose usages differ from the CSR.
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=Press 4", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.NonRepudiation | X509KeyUsageFlags.KeyEncipherment
            | X509KeyUsageFlags.DataEncipherment | X509KeyUsageFlags.KeyCertSign,
            critical: true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            [new Oid("1.3.6.1.5.5.7.3.1"), new Oid("1.3.6.1.5.5.7.3.2")], critical: false));

        Assert.Equal(
            ["digital signature", "content commitment", "key encipherment", "data encipherment", "cert sign", "server auth", "client auth"],
            CertManagerSigner.Usages(CertificateType.RsaSha256, request.CreateSigningRequest()));
    }

    [Fact]
    public void UsagesAreThoseOfOpcUaOnlyWhenTheCsrHasNoUsageExtension()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=Press 4", ecdsa, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyAgreement, critical: true));

        Assert.Equal(
            ["digital signature", "key agreement"],
            CertManagerSigner.Usages(CertificateType.NistP256, request.CreateSigningRequest()));
        Assert.Equal(
            CertManagerSigner.Usages(CertificateType.NistP256),
            CertManagerSigner.Usages(CertificateType.NistP256, CreateCsr(CertificateType.NistP256)));
    }

    [Fact]
    public async Task PendingRequestIsPolledUntilReady()
    {
        var reads = 0;
        _api.OnRead = resource =>
        {
            if (++reads < 3)
            {
                SetStatus(resource, Condition("Ready", "False", "Pending", "Waiting for approval"));
                return;
            }

            resource.Remove("status");
            IssueWithLocalCa(resource);
        };
        using var signer = CreateSigner();

        using var result = await signer.SignAsync(new SigningRequest(CreateCsr(CertificateType.RsaSha256), Profile(CertificateType.RsaSha256)), Limited());

        Assert.Equal(3, reads);
    }

    [Theory]
    [InlineData("Denied", "True", "Denied", "denied by approver-policy")]
    [InlineData("InvalidRequest", "True", "BadConfig", "unknown usage")]
    [InlineData("Ready", "False", "Failed", "issuer is not ready")]
    public async Task RejectionsAreReportedAndTheRequestIsKept(string type, string status, string reason, string message)
    {
        _api.OnRead = resource => SetStatus(resource, Condition(type, status, reason, message));
        using var signer = CreateSigner();

        var exception = await Assert.ThrowsAsync<GdsPushException>(async () =>
            await signer.SignAsync(new SigningRequest(CreateCsr(CertificateType.RsaSha256), Profile(CertificateType.RsaSha256)), Limited()));

        Assert.Equal(GdsPushErrorKind.SignerRejected, exception.Kind);
        Assert.Contains(message, exception.Message, StringComparison.Ordinal);
        Assert.Single(_api.Requests);
    }

    [Fact]
    public async Task CancelledRequestIsDeleted()
    {
        _api.OnRead = resource => SetStatus(resource, Condition("Ready", "False", "Pending", "Waiting"));
        using var signer = CreateSigner();
        using var cancel = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        cancel.CancelAfter(TimeSpan.FromMilliseconds(600));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            await signer.SignAsync(new SigningRequest(CreateCsr(CertificateType.RsaSha256), Profile(CertificateType.RsaSha256)), cancel.Token));

        Assert.Empty(_api.Requests);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(2)]
    public async Task OnlyTheConfiguredNumberOfRequestsIsKept(int keepLast)
    {
        _api.OnRead = IssueWithLocalCa;
        using var signer = CreateSigner(o => o with { KeepLast = keepLast });
        for (var i = 0; i < 4; i++)
        {
            using var result = await signer.SignAsync(new SigningRequest(CreateCsr(CertificateType.RsaSha256), Profile(CertificateType.RsaSha256)), Limited());
        }

        var names = _api.Created.ToList();

        Assert.Equal(names.TakeLast(keepLast).Order(StringComparer.Ordinal), _api.Requests.Keys.Order(StringComparer.Ordinal));
    }

    [Fact]
    public void ChainContainsIntermediatesAndTheCaWithoutDuplicates()
    {
        using var root = new LocalTestSigner(new LocalTestSignerOptions { CaSubject = "CN=Root" });
        using var leafKey = RSA.Create(2048);
        using var leaf = new CertificateRequest("CN=Leaf", leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1).CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays(1));
        var status = new CertificateRequestStatus
        {
            Conditions = [new CertificateRequestCondition { Type = "Ready", Status = "True" }],
            Certificate = Pem(leaf, _ca.Certificate),
            Ca = Pem(_ca.Certificate, root.Certificate),
        };

        using var result = CertManagerSigner.Evaluate("test", status)!;

        Assert.Equal(leaf.Thumbprint, result.Certificate.Thumbprint);
        Assert.Equal([_ca.Certificate.Thumbprint, root.Certificate.Thumbprint], result.IssuerChain.Select(c => c.Thumbprint));
    }

    [Fact]
    public void ReadyWithoutCertificateIsStillPending() =>
        Assert.Null(CertManagerSigner.Evaluate("test", new CertificateRequestStatus
        {
            Conditions = [new CertificateRequestCondition { Type = "Ready", Status = "True" }],
        }));

    [Fact]
    public async Task ForbiddenApiCallIsReportedAsRejection()
    {
        _api.FailCreateWith = HttpStatusCode.Forbidden;
        _api.FailCreateMessage = "admission webhook \\\"example\\\" denied the request: not allowed";
        using var signer = CreateSigner();

        var exception = await Assert.ThrowsAsync<GdsPushException>(async () =>
            await signer.SignAsync(new SigningRequest(CreateCsr(CertificateType.RsaSha256), Profile(CertificateType.RsaSha256)), Limited()));

        Assert.Equal(GdsPushErrorKind.SignerRejected, exception.Kind);
        Assert.Contains("403", exception.Message, StringComparison.Ordinal);
        Assert.Contains("denied the request: not allowed", exception.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(30 * 24, 0, 0, "720h0m0s")]
    [InlineData(1, 30, 15, "1h30m15s")]
    [InlineData(0, 45, 0, "0h45m0s")]
    public void DurationUsesTheGoFormat(int hours, int minutes, int seconds, string expected) =>
        Assert.Equal(expected, CertManagerSigner.FormatDuration(new TimeSpan(hours, minutes, seconds)));

    private CertManagerSigner CreateSigner(Func<CertManagerSignerOptions, CertManagerSignerOptions>? configure = null)
    {
        var options = new CertManagerSignerOptions
        {
            Namespace = "plant",
            IssuerRef = new IssuerReference("opcua-ca"),
            MaxPollInterval = TimeSpan.FromMilliseconds(200),
        };
        return new CertManagerSigner(FakeCertManager.CreateClient(_api), configure?.Invoke(options) ?? options);
    }

    /// <summary>Plays cert-manager with a CA issuer: signs the CSR and marks the request ready.</summary>
    private void IssueWithLocalCa(JsonObject resource)
    {
        if (resource["status"] is not null)
        {
            return;
        }

        var csr = DecodeCsr(resource);
        var type = resource["spec"]!["usages"]!.AsArray().Count == 6 ? CertificateType.RsaSha256 : CertificateType.NistP256;
        using var signed = _ca.SignAsync(new SigningRequest(csr, Profile(type))).AsTask().GetAwaiter().GetResult();
        resource["status"] = new JsonObject
        {
            ["conditions"] = new JsonArray(Condition("Ready", "True", "Issued", "Certificate fetched from issuer successfully")),
            ["certificate"] = Convert.ToBase64String(Pem(signed.Certificate)),
            ["ca"] = Convert.ToBase64String(Pem(_ca.Certificate)),
        };
    }

    private static byte[] DecodeCsr(JsonObject resource)
    {
        var pem = Encoding.ASCII.GetString(Convert.FromBase64String(resource["spec"]!["request"]!.GetValue<string>()));
        return PemEncoding.TryFind(pem, out var fields) ? Convert.FromBase64String(pem[fields.Base64Data]) : [];
    }

    private static void SetStatus(JsonObject resource, JsonObject condition) =>
        resource["status"] = new JsonObject { ["conditions"] = new JsonArray(condition) };

    private static JsonObject Condition(string type, string status, string reason, string message) =>
        new() { ["type"] = type, ["status"] = status, ["reason"] = reason, ["message"] = message };

    private static byte[] Pem(params X509Certificate2[] certificates) =>
        Encoding.ASCII.GetBytes(string.Concat(certificates.Select(c => c.ExportCertificatePem() + "\n")));

    private static CertificateProfile Profile(CertificateType type) => new()
    {
        CertificateType = type,
        ApplicationUri = ApplicationUri,
        Subject = "CN=Press 4, O=Example",
        Lifetime = TimeSpan.FromDays(30),
    };

    private static byte[] CreateCsr(CertificateType type)
    {
        var san = new SubjectAlternativeNameBuilder();
        san.AddUri(new Uri(ApplicationUri));
        if (type == CertificateType.RsaSha256)
        {
            using var rsa = RSA.Create(2048);
            var request = new CertificateRequest("CN=Press 4, O=Example", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(san.Build());
            return request.CreateSigningRequest();
        }

        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ecRequest = new CertificateRequest("CN=Press 4, O=Example", ecdsa, HashAlgorithmName.SHA256);
        ecRequest.CertificateExtensions.Add(san.Build());
        return ecRequest.CreateSigningRequest();
    }
}
