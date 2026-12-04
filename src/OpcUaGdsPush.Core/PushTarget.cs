using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace OpcUaGdsPush;

/// <summary>
/// An OPC UA server whose certificates are managed through its <c>ServerConfiguration</c> object.
/// </summary>
public sealed record PushTarget
{
    /// <summary>Endpoint URL, for example <c>opc.tcp://press4.example.test:4840</c>.</summary>
    public required Uri EndpointUrl { get; init; }

    /// <summary>User that is mapped to the SecurityAdmin role on the server.</summary>
    public required PushCredentials Credentials { get; init; }

    /// <summary>How the server certificate is checked when connecting.</summary>
    public required ServerTrust ServerTrust { get; init; }
}

/// <summary>User name and password of a SecurityAdmin user.</summary>
public sealed class PushCredentials
{
    /// <summary>Creates credentials.</summary>
    public PushCredentials(string userName, string password)
    {
        ArgumentException.ThrowIfNullOrEmpty(userName);
        ArgumentNullException.ThrowIfNull(password);
        UserName = userName;
        Password = password;
    }

    /// <summary>User name.</summary>
    public string UserName { get; }

    /// <summary>Password.</summary>
    public string Password { get; }

    /// <summary>Returns the user name only, so that the password never ends up in logs.</summary>
    public override string ToString() => UserName;
}

/// <summary>
/// Defines which server certificates the core accepts when it connects.
/// </summary>
/// <remarks>
/// A certificate is accepted when it chains to one of <see cref="CertificateAuthorities"/>, or when it is
/// not trusted but its SHA-256 fingerprint is one of <see cref="PinnedFingerprints"/>. Pinning is meant for
/// the bootstrap of a device whose certificate is not yet issued by the CA.
/// </remarks>
public sealed class ServerTrust
{
    private ServerTrust(
        IReadOnlyList<X509Certificate2> certificateAuthorities,
        IReadOnlyList<CertificateRevocationList> crls,
        IReadOnlyList<string> pinnedFingerprints)
    {
        CertificateAuthorities = certificateAuthorities;
        Crls = crls;
        PinnedFingerprints = pinnedFingerprints;
    }

    /// <summary>CA certificates that issue server certificates.</summary>
    public IReadOnlyList<X509Certificate2> CertificateAuthorities { get; }

    /// <summary>CRLs of the CAs, used for the revocation check of server certificates.</summary>
    public IReadOnlyList<CertificateRevocationList> Crls { get; }

    /// <summary>Accepted SHA-256 fingerprints of untrusted server certificates, upper-case hex without separators.</summary>
    public IReadOnlyList<string> PinnedFingerprints { get; }

    /// <summary>Creates a trust definition.</summary>
    /// <param name="certificateAuthorities">CA certificates that issue server certificates.</param>
    /// <param name="crls">CRLs of the CAs.</param>
    /// <param name="pinnedFingerprints">SHA-256 fingerprints, hex, with or without <c>:</c> separators.</param>
    public static ServerTrust Create(
        IEnumerable<X509Certificate2>? certificateAuthorities = null,
        IEnumerable<CertificateRevocationList>? crls = null,
        IEnumerable<string>? pinnedFingerprints = null)
    {
        var cas = certificateAuthorities?.ToList() ?? [];
        var pins = (pinnedFingerprints ?? []).Select(NormalizeFingerprint).Distinct(StringComparer.Ordinal).ToList();
        if (cas.Count == 0 && pins.Count == 0)
        {
            throw new ArgumentException("At least one CA certificate or pinned fingerprint is required.", nameof(certificateAuthorities));
        }

        return new ServerTrust(cas, crls?.ToList() ?? [], pins);
    }

    /// <summary>Returns the SHA-256 fingerprint of a certificate in the format of <see cref="PinnedFingerprints"/>.</summary>
    public static string Fingerprint(ReadOnlySpan<byte> certificate) => Convert.ToHexString(SHA256.HashData(certificate));

    private static string NormalizeFingerprint(string fingerprint)
    {
        var normalized = fingerprint.Replace(":", string.Empty, StringComparison.Ordinal).Trim().ToUpperInvariant();
        if (normalized.Length != 64 || !normalized.All(Uri.IsHexDigit))
        {
            throw new ArgumentException($"'{fingerprint}' is not a SHA-256 fingerprint.", nameof(fingerprint));
        }

        return normalized;
    }
}

/// <summary>
/// The application certificate the core uses as OPC UA client. The server must trust it.
/// </summary>
public sealed class ClientIdentity
{
    /// <summary>Creates a client identity.</summary>
    /// <param name="certificate">Certificate with private key and an ApplicationUri in its URI SAN.</param>
    /// <param name="applicationName">Application name shown to the server.</param>
    public ClientIdentity(X509Certificate2 certificate, string applicationName = "OpcUaGdsPush")
    {
        ArgumentNullException.ThrowIfNull(certificate);
        ArgumentException.ThrowIfNullOrEmpty(applicationName);
        if (!certificate.HasPrivateKey)
        {
            throw new ArgumentException("The client certificate needs its private key.", nameof(certificate));
        }

        ApplicationUri = Internal.X509Asn1.GetSubjectAlternativeNameUris(certificate) is [var uri, ..]
            ? uri
            : throw new ArgumentException("The client certificate has no URI subject alternative name.", nameof(certificate));
        Certificate = certificate;
        ApplicationName = applicationName;
    }

    /// <summary>Certificate with private key.</summary>
    public X509Certificate2 Certificate { get; }

    /// <summary>ApplicationUri from the URI SAN of the certificate.</summary>
    public string ApplicationUri { get; }

    /// <summary>Application name.</summary>
    public string ApplicationName { get; }
}

/// <summary>
/// Supplies the current client identity. Implementations can reload it, for example when a
/// Kubernetes Secret changes; the core asks for it whenever it opens a session.
/// </summary>
public interface IClientIdentityProvider
{
    /// <summary>Returns the identity to use for the next session.</summary>
    ValueTask<ClientIdentity> GetIdentityAsync(CancellationToken cancellationToken = default);
}

/// <summary>Provides a fixed client identity.</summary>
public sealed class StaticClientIdentityProvider(ClientIdentity identity) : IClientIdentityProvider
{
    /// <inheritdoc />
    public ValueTask<ClientIdentity> GetIdentityAsync(CancellationToken cancellationToken = default) => ValueTask.FromResult(identity);
}
