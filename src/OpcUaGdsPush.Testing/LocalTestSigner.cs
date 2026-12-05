using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace OpcUaGdsPush.Testing;

/// <summary>Settings for <see cref="LocalTestSigner"/>.</summary>
public sealed record LocalTestSignerOptions
{
    /// <summary>Key algorithm of the CA. Default: RSA 2048 with SHA-256.</summary>
    public CertificateType CaKeyType { get; init; } = CertificateType.RsaSha256;

    /// <summary>Subject of the CA certificate.</summary>
    public string CaSubject { get; init; } = "CN=OpcUaGdsPush Local Test CA, O=opcua-gds-push";

    /// <summary>
    /// URL of the CA's CRL, written into the certificates it issues like a real PKI does; none if null.
    /// </summary>
    public Uri? CrlDistributionPoint { get; init; }

    /// <summary>
    /// Also write <see cref="CrlDistributionPoint"/> into the self-signed CA certificate. Default: false,
    /// because real CA certificates point to the parent's CRL or have no distribution point.
    /// </summary>
    public bool CrlDistributionPointInCaCertificate { get; init; }

    /// <summary>Time until the next update of CRLs created by <see cref="LocalTestSigner.CreateCrl"/>. Default: 7 days.</summary>
    public TimeSpan CrlLifetime { get; init; } = TimeSpan.FromDays(7);

    /// <summary>Clock used for validity periods. Default: the system clock.</summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;
}

/// <summary>
/// Signer with an in-memory CA for development and tests. It signs every request like a CA that
/// fulfils the issuer contract: subject and SANs from the CSR, OPC UA key usages and both EKUs.
/// Not for production use.
/// </summary>
public sealed class LocalTestSigner : ICertificateSigner, IDisposable
{
    private static readonly Oid ServerAuth = new("1.3.6.1.5.5.7.3.1");
    private static readonly Oid ClientAuth = new("1.3.6.1.5.5.7.3.2");

    private readonly LocalTestSignerOptions _options;
    private readonly AsymmetricAlgorithm _key;
    private readonly HashAlgorithmName _hash;
    private readonly List<(byte[] Serial, DateTimeOffset RevokedAt)> _revoked = [];
    private BigInteger _crlNumber = BigInteger.Zero;

    /// <summary>Creates a signer with a new CA.</summary>
    public LocalTestSigner(LocalTestSignerOptions? options = null)
    {
        _options = options ?? new LocalTestSignerOptions();
        CertificateRequest request;
        switch (_options.CaKeyType)
        {
            case CertificateType.RsaSha256:
                var rsa = RSA.Create(2048);
                _key = rsa;
                _hash = HashAlgorithmName.SHA256;
                request = new CertificateRequest(_options.CaSubject, rsa, _hash, RSASignaturePadding.Pkcs1);
                break;
            case CertificateType.NistP256:
            case CertificateType.NistP384:
                var p384 = _options.CaKeyType == CertificateType.NistP384;
                var ecdsa = ECDsa.Create(p384 ? ECCurve.NamedCurves.nistP384 : ECCurve.NamedCurves.nistP256);
                _key = ecdsa;
                _hash = p384 ? HashAlgorithmName.SHA384 : HashAlgorithmName.SHA256;
                request = new CertificateRequest(_options.CaSubject, ecdsa, _hash);
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(options), _options.CaKeyType, "Unsupported CA key type.");
        }

        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        if (_options.CrlDistributionPoint is { } cdp && _options.CrlDistributionPointInCaCertificate)
        {
            request.CertificateExtensions.Add(
                CertificateRevocationListBuilder.BuildCrlDistributionPointExtension([cdp.AbsoluteUri]));
        }

        var now = _options.TimeProvider.GetUtcNow();
        Certificate = request.CreateSelfSigned(now.AddDays(-1), now.AddYears(5));
    }

    /// <summary>CA certificate including its private key.</summary>
    public X509Certificate2 Certificate { get; }

    /// <summary>Number of requests signed so far.</summary>
    public int IssuedCount { get; private set; }

    /// <inheritdoc />
    public ValueTask<SigningResult> SignAsync(SigningRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();

        var csr = CertificateRequest.LoadSigningRequest(
            request.Csr.Span,
            _hash,
            out _,
            CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions,
            _key is RSA ? RSASignaturePadding.Pkcs1 : null);

        var san = csr.CertificateExtensions.OfType<X509SubjectAlternativeNameExtension>().FirstOrDefault();
        csr.CertificateExtensions.Clear();
        if (san is not null)
        {
            csr.CertificateExtensions.Add(san);
        }

        var usages = X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.NonRepudiation;
        if (request.Profile.CertificateType == CertificateType.RsaSha256)
        {
            usages |= X509KeyUsageFlags.KeyEncipherment | X509KeyUsageFlags.DataEncipherment;
        }

        csr.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        csr.CertificateExtensions.Add(new X509KeyUsageExtension(usages, true));
        csr.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([ServerAuth, ClientAuth], false));
        csr.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(csr.PublicKey, false));
        csr.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(Certificate, true, false));
        if (_options.CrlDistributionPoint is { } cdp)
        {
            csr.CertificateExtensions.Add(CertificateRevocationListBuilder.BuildCrlDistributionPointExtension([cdp.AbsoluteUri]));
        }

        var serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        var now = _options.TimeProvider.GetUtcNow();
        // A generator for the CA key lets an RSA CA sign ECC requests and vice versa.
        var generator = _key is RSA rsa
            ? X509SignatureGenerator.CreateForRSA(rsa, RSASignaturePadding.Pkcs1)
            : X509SignatureGenerator.CreateForECDsa((ECDsa)_key);
        using var unsigned = csr.Create(
            Certificate.SubjectName, generator, now.AddMinutes(-5), now.AddMinutes(-5) + request.Profile.Lifetime, serial);
        var issued = X509CertificateLoader.LoadCertificate(unsigned.RawData);
        IssuedCount++;

        return ValueTask.FromResult(new SigningResult(issued, [X509CertificateLoader.LoadCertificate(Certificate.RawData)]));
    }

    /// <summary>Marks a certificate as revoked in CRLs created afterwards.</summary>
    public void Revoke(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        _revoked.Add((certificate.GetSerialNumber().Reverse().ToArray(), _options.TimeProvider.GetUtcNow()));
    }

    /// <summary>Creates a CRL signed by the CA, valid for <see cref="LocalTestSignerOptions.CrlLifetime"/>.</summary>
    public CertificateRevocationList CreateCrl()
    {
        var builder = new CertificateRevocationListBuilder();
        foreach (var (serial, revokedAt) in _revoked)
        {
            builder.AddEntry(serial, revokedAt);
        }

        _crlNumber++;
        var now = _options.TimeProvider.GetUtcNow();
        var der = builder.Build(
            Certificate,
            _crlNumber,
            now + _options.CrlLifetime,
            _hash,
            _key is RSA ? RSASignaturePadding.Pkcs1 : null,
            now.AddMinutes(-5));
        return CertificateRevocationList.Parse(der);
    }

    /// <inheritdoc />
    public void Dispose()
    {
        Certificate.Dispose();
        _key.Dispose();
    }
}
