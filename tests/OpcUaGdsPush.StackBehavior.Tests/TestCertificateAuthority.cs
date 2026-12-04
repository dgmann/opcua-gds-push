using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace OpcUaGdsPush.StackBehavior.Tests;

/// <summary>
/// In-memory RSA CA that signs CSRs the way the issuer contract in docs/spec.md requires.
/// Uses only System.Security.Cryptography so that it does not depend on the OPC UA stack.
/// </summary>
internal sealed class TestCertificateAuthority : IDisposable
{
    private static readonly Oid ServerAuth = new("1.3.6.1.5.5.7.3.1");
    private static readonly Oid ClientAuth = new("1.3.6.1.5.5.7.3.2");

    private readonly RSA _key;

    public TestCertificateAuthority(string subject = "CN=OpcUaGdsPush Test CA, O=opcua-gds-push")
    {
        _key = RSA.Create(2048);
        var request = new CertificateRequest(subject, _key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature,
            critical: true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));

        var now = DateTimeOffset.UtcNow;
        Certificate = request.CreateSelfSigned(now.AddDays(-1), now.AddYears(1));

        // OPC UA servers expect a CRL for every CA in their trust list, even an empty one.
        Crl = new CertificateRevocationListBuilder().Build(
            Certificate,
            BigInteger.One,
            now.AddDays(7),
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1,
            thisUpdate: now.AddMinutes(-5));
    }

    /// <summary>CA certificate including its private key.</summary>
    public X509Certificate2 Certificate { get; }

    /// <summary>Empty CRL issued by the CA, DER encoded.</summary>
    public byte[] Crl { get; }

    /// <summary>
    /// Signs a PKCS#10 request. Subject and SANs come from the CSR; usages are set by the CA.
    /// </summary>
    public X509Certificate2 Sign(byte[] csr, TimeSpan lifetime)
    {
        var request = CertificateRequest.LoadSigningRequest(
            csr,
            HashAlgorithmName.SHA256,
            CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions,
            RSASignaturePadding.Pkcs1);

        // Keep the requested subject alternative names, replace everything the CA decides on.
        var san = request.CertificateExtensions.OfType<X509SubjectAlternativeNameExtension>().SingleOrDefault()
            ?? throw new InvalidOperationException("The CSR has no subject alternative name.");
        request.CertificateExtensions.Clear();
        request.CertificateExtensions.Add(san);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.DigitalSignature
            | X509KeyUsageFlags.NonRepudiation
            | X509KeyUsageFlags.KeyEncipherment
            | X509KeyUsageFlags.DataEncipherment,
            critical: true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([ServerAuth, ClientAuth], false));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(
            Certificate, includeKeyIdentifier: true, includeIssuerAndSerial: false));

        var serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        var now = DateTimeOffset.UtcNow;
        return request.Create(Certificate, now.AddMinutes(-5), now.Add(lifetime), serial);
    }

    public void Dispose()
    {
        Certificate.Dispose();
        _key.Dispose();
    }
}
