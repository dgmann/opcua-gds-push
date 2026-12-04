using System.Net;

namespace OpcUaGdsPush;

/// <summary>
/// Describes the application certificate a server should get.
/// </summary>
public sealed record CertificateProfile
{
    /// <summary>Certificate type, which determines key algorithm and required key usages.</summary>
    public required CertificateType CertificateType { get; init; }

    /// <summary>Application URI of the server; must appear as URI subject alternative name.</summary>
    public required string ApplicationUri { get; init; }

    /// <summary>Requested subject distinguished name, for example <c>CN=Press 4, O=Example, DC=press4</c>.</summary>
    public required string Subject { get; init; }

    /// <summary>DNS names that must appear as subject alternative names.</summary>
    public IReadOnlyList<string> DnsNames { get; init; } = [];

    /// <summary>IP addresses that must appear as subject alternative names.</summary>
    public IReadOnlyList<IPAddress> IpAddresses { get; init; } = [];

    /// <summary>Requested certificate lifetime.</summary>
    public required TimeSpan Lifetime { get; init; }
}
