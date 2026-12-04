using System.Security.Cryptography.X509Certificates;

namespace OpcUaGdsPush;

/// <summary>
/// Signs certificate signing requests created by OPC UA servers.
/// </summary>
/// <remarks>
/// Implementations decide how the CSR is signed (cert-manager, a local CA, an external PKI).
/// They report a rejection with a <see cref="GdsPushException"/> of kind
/// <see cref="GdsPushErrorKind.SignerRejected"/> or <see cref="GdsPushErrorKind.SignerTimeout"/>.
/// The core validates every result before it pushes it.
/// </remarks>
public interface ICertificateSigner
{
    /// <summary>Signs the request and returns the certificate with its issuer chain.</summary>
    ValueTask<SigningResult> SignAsync(SigningRequest request, CancellationToken cancellationToken = default);
}

/// <summary>
/// A CSR created by a server together with the profile it was requested for.
/// </summary>
/// <param name="Csr">PKCS#10 request, DER encoded.</param>
/// <param name="Profile">Profile the certificate must satisfy.</param>
public sealed record SigningRequest(ReadOnlyMemory<byte> Csr, CertificateProfile Profile);

/// <summary>
/// Certificate issued for a <see cref="SigningRequest"/>. Owns and disposes the certificates.
/// </summary>
public sealed class SigningResult : IDisposable
{
    /// <summary>Creates a result.</summary>
    /// <param name="certificate">Issued certificate, without private key.</param>
    /// <param name="issuerChain">Issuer certificates from the issuing CA up to, but not necessarily including, the root.</param>
    public SigningResult(X509Certificate2 certificate, IReadOnlyList<X509Certificate2> issuerChain)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        ArgumentNullException.ThrowIfNull(issuerChain);
        Certificate = certificate;
        IssuerChain = issuerChain;
    }

    /// <summary>Issued certificate.</summary>
    public X509Certificate2 Certificate { get; }

    /// <summary>Issuer certificates, issuing CA first.</summary>
    public IReadOnlyList<X509Certificate2> IssuerChain { get; }

    /// <inheritdoc />
    public void Dispose()
    {
        Certificate.Dispose();
        foreach (var issuer in IssuerChain)
        {
            issuer.Dispose();
        }
    }
}
