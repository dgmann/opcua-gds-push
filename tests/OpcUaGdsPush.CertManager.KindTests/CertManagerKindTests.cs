using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using k8s;
using Xunit;

namespace OpcUaGdsPush.CertManager.KindTests;

/// <summary>
/// Signs CSRs through a real cert-manager. Requires the issuers from <c>issuers.yaml</c> and
/// <c>OPCUA_GDS_PUSH_KIND=1</c>; the kubeconfig is taken from the default location.
/// </summary>
public sealed class CertManagerKindTests
{
    private const string Namespace = "opcua-gds-push-tests";
    private const string ApplicationUri = "urn:kind:opcua-gds-push:test-server";

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static bool Enabled => Environment.GetEnvironmentVariable("OPCUA_GDS_PUSH_KIND") == "1";

    [Theory]
    [InlineData(CertificateType.RsaSha256, "opcua-rsa-ca")]
    [InlineData(CertificateType.NistP256, "opcua-ecc-ca")]
    public async Task CaIssuerFulfilsTheIssuerContractExceptForTheCrl(CertificateType type, string issuer)
    {
        Assert.SkipUnless(Enabled, "Set OPCUA_GDS_PUSH_KIND=1 and run against a kind cluster with cert-manager.");
        using var kubernetes = new Kubernetes(KubernetesClientConfiguration.BuildConfigFromConfigFile());
        using var signer = new CertManagerSigner(kubernetes, new CertManagerSignerOptions
        {
            Namespace = Namespace,
            IssuerRef = new IssuerReference(issuer, "ClusterIssuer"),
            KeepLast = 1,
        });
        var profile = new CertificateProfile
        {
            CertificateType = type,
            ApplicationUri = ApplicationUri,
            Subject = "CN=Kind Test Server, O=opcua-gds-push",
            DnsNames = ["test-server.opcua-gds-push-tests.svc"],
            IpAddresses = [System.Net.IPAddress.Parse("10.96.0.42")],
            Lifetime = TimeSpan.FromHours(24),
        };
        var csr = CreateCsr(type, profile);

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        timeout.CancelAfter(TimeSpan.FromMinutes(2));
        using var result = await signer.SignAsync(new SigningRequest(csr, profile), timeout.Token);

        var secret = await kubernetes.CoreV1.ReadNamespacedSecretAsync(issuer, "cert-manager", cancellationToken: Ct);
        using var ca = X509Certificate2.CreateFromPem(Encoding.ASCII.GetString(secret.Data["ca.crt"]));
        var validation = IssuedCertificateValidator.Validate(new IssuedCertificateCheck
        {
            Certificate = result.Certificate,
            IssuerChain = result.IssuerChain,
            Csr = csr,
            Profile = profile,
            TrustAnchors = [ca],
            Now = DateTimeOffset.UtcNow,
        });

        Assert.True(validation.IsValid, string.Join(Environment.NewLine, validation.Failures));
    }

    private static byte[] CreateCsr(CertificateType type, CertificateProfile profile)
    {
        var san = new SubjectAlternativeNameBuilder();
        san.AddUri(new Uri(profile.ApplicationUri));
        foreach (var dns in profile.DnsNames)
        {
            san.AddDnsName(dns);
        }

        foreach (var ip in profile.IpAddresses)
        {
            san.AddIpAddress(ip);
        }

        if (type == CertificateType.RsaSha256)
        {
            using var rsa = RSA.Create(2048);
            var request = new CertificateRequest(profile.Subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(san.Build());
            return request.CreateSigningRequest();
        }

        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ecRequest = new CertificateRequest(profile.Subject, ecdsa, HashAlgorithmName.SHA256);
        ecRequest.CertificateExtensions.Add(san.Build());
        return ecRequest.CreateSigningRequest();
    }
}
