using System.Security.Cryptography.X509Certificates;

namespace OpcUaGdsPush;

/// <summary>A certificate assigned to the server, as returned by <c>GetCertificates</c>.</summary>
/// <param name="CertificateType">Certificate type; null for types the core does not manage.</param>
/// <param name="CertificateTypeId">The certificate type NodeId as text.</param>
/// <param name="Certificate">DER encoding of the certificate.</param>
public sealed record InstalledCertificate(CertificateType? CertificateType, string CertificateTypeId, ReadOnlyMemory<byte> Certificate);

/// <summary>
/// A session to the <c>ServerConfiguration</c> object of one server, connected with SignAndEncrypt as
/// SecurityAdmin. The methods map one to one to the push model of OPC 10000-12, on the default
/// application certificate group.
/// </summary>
/// <remarks>
/// A session is not thread-safe. Changes are staged in a transaction that belongs to this session;
/// the server discards it when the session closes without <see cref="ApplyChangesAsync"/>.
/// </remarks>
public interface IPushSession : IAsyncDisposable
{
    /// <summary>The server certificate the secure channel was established with.</summary>
    ReadOnlyMemory<byte> ServerCertificate { get; }

    /// <summary>Returns the certificates of the default application group.</summary>
    ValueTask<IReadOnlyList<InstalledCertificate>> GetCertificatesAsync(CancellationToken cancellationToken = default);

    /// <summary>Reads the trust list of the default application group.</summary>
    ValueTask<TrustListContent> ReadTrustListAsync(CancellationToken cancellationToken = default);

    /// <summary>Replaces the trust list. Returns true when <see cref="ApplyChangesAsync"/> is required.</summary>
    /// <exception cref="GdsPushException">Kind <see cref="GdsPushErrorKind.TrustListTooLarge"/> when the server would not accept the size.</exception>
    ValueTask<bool> WriteTrustListAsync(TrustListContent trustList, CancellationToken cancellationToken = default);

    /// <summary>Has the server create a CSR, with a new key pair when <paramref name="regenerateKey"/> is true.</summary>
    ValueTask<byte[]> CreateSigningRequestAsync(
        CertificateType certificateType, string subject, bool regenerateKey, CancellationToken cancellationToken = default);

    /// <summary>Stages a new application certificate. Returns true when <see cref="ApplyChangesAsync"/> is required.</summary>
    ValueTask<bool> UpdateCertificateAsync(
        CertificateType certificateType,
        X509Certificate2 certificate,
        IReadOnlyList<X509Certificate2> issuerChain,
        CancellationToken cancellationToken = default);

    /// <summary>Activates the staged changes. The server closes channels that use the old certificate.</summary>
    ValueTask ApplyChangesAsync(CancellationToken cancellationToken = default);

    /// <summary>Discards the staged changes.</summary>
    ValueTask CancelChangesAsync(CancellationToken cancellationToken = default);
}

/// <summary>Opens push sessions.</summary>
public interface IPushSessionFactory
{
    /// <summary>Connects to the server and returns a session.</summary>
    /// <exception cref="GdsPushException">The server is unreachable, untrusted or denies access.</exception>
    ValueTask<IPushSession> OpenAsync(PushTarget target, CancellationToken cancellationToken = default);
}
