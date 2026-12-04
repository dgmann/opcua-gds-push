using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace OpcUaGdsPush.Core.Tests;

/// <summary>Creates CSRs and deliberately non-compliant certificates for tests.</summary>
internal static class TestCertificates
{
    public const string ApplicationUri = "urn:press4:opcua-server";

    public static CertificateProfile Profile(CertificateType type = CertificateType.RsaSha256) => new()
    {
        CertificateType = type,
        ApplicationUri = ApplicationUri,
        Subject = "CN=Press 4, O=Example",
        DnsNames = ["press4.example.test"],
        IpAddresses = [System.Net.IPAddress.Parse("192.0.2.10")],
        Lifetime = TimeSpan.FromDays(30),
    };

    /// <summary>Creates a CSR like an OPC UA server would, with a new key.</summary>
    public static byte[] CreateCsr(CertificateType type, string applicationUri = ApplicationUri)
    {
        var san = new SubjectAlternativeNameBuilder();
        san.AddUri(new Uri(applicationUri));
        san.AddDnsName("press4.example.test");
        san.AddIpAddress(System.Net.IPAddress.Parse("192.0.2.10"));

        CertificateRequest request;
        if (type == CertificateType.RsaSha256)
        {
            using var rsa = RSA.Create(2048);
            request = new CertificateRequest("CN=Press 4, O=Example", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(san.Build());
            return request.CreateSigningRequest();
        }

        using var ecdsa = ECDsa.Create(type == CertificateType.NistP384 ? ECCurve.NamedCurves.nistP384 : ECCurve.NamedCurves.nistP256);
        request = new CertificateRequest("CN=Press 4, O=Example", ecdsa, type == CertificateType.NistP384 ? HashAlgorithmName.SHA384 : HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(san.Build());
        return request.CreateSigningRequest();
    }

    /// <summary>
    /// Issues a certificate for the CSR with an RSA CA, starting from compliant extensions
    /// that <paramref name="customize"/> can change.
    /// </summary>
    public static X509Certificate2 Issue(
        X509Certificate2 ca,
        byte[] csr,
        Action<CertificateRequest>? customize = null,
        TimeSpan? lifetime = null)
    {
        var request = CertificateRequest.LoadSigningRequest(
            csr, HashAlgorithmName.SHA256, CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions, RSASignaturePadding.Pkcs1);
        var san = request.CertificateExtensions.OfType<X509SubjectAlternativeNameExtension>().Single();
        request.CertificateExtensions.Clear();
        request.CertificateExtensions.Add(san);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.NonRepudiation
            | X509KeyUsageFlags.KeyEncipherment | X509KeyUsageFlags.DataEncipherment, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            [new Oid("1.3.6.1.5.5.7.3.1"), new Oid("1.3.6.1.5.5.7.3.2")], false));
        request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(ca, true, false));
        customize?.Invoke(request);

        var start = DateTimeOffset.UtcNow.AddMinutes(-5);
        return request.Create(ca, start, start + (lifetime ?? TimeSpan.FromDays(30)), RandomNumberGenerator.GetBytes(16));
    }

    public static void Replace<T>(CertificateRequest request, X509Extension replacement)
        where T : X509Extension
    {
        var existing = request.CertificateExtensions.OfType<T>().ToList();
        foreach (var extension in existing)
        {
            request.CertificateExtensions.Remove(extension);
        }

        request.CertificateExtensions.Add(replacement);
    }
}
