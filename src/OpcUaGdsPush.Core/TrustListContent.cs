using System.Security.Cryptography.X509Certificates;

namespace OpcUaGdsPush;

/// <summary>
/// Content of a server trust list (OPC 10000-12 TrustListDataType), DER encoded.
/// </summary>
public sealed class TrustListContent
{
    /// <summary>Creates a trust list. Duplicate entries are removed.</summary>
    public TrustListContent(
        IEnumerable<ReadOnlyMemory<byte>> trustedCertificates,
        IEnumerable<ReadOnlyMemory<byte>> trustedCrls,
        IEnumerable<ReadOnlyMemory<byte>> issuerCertificates,
        IEnumerable<ReadOnlyMemory<byte>> issuerCrls)
    {
        TrustedCertificates = Distinct(trustedCertificates);
        TrustedCrls = Distinct(trustedCrls);
        IssuerCertificates = Distinct(issuerCertificates);
        IssuerCrls = Distinct(issuerCrls);
    }

    /// <summary>An empty trust list.</summary>
    public static TrustListContent Empty { get; } = new([], [], [], []);

    /// <summary>Trusted certificates: CAs and individual peers.</summary>
    public IReadOnlyList<ReadOnlyMemory<byte>> TrustedCertificates { get; }

    /// <summary>CRLs of the trusted CAs.</summary>
    public IReadOnlyList<ReadOnlyMemory<byte>> TrustedCrls { get; }

    /// <summary>Issuer certificates that complete chains without being trusted themselves.</summary>
    public IReadOnlyList<ReadOnlyMemory<byte>> IssuerCertificates { get; }

    /// <summary>CRLs of the issuer certificates.</summary>
    public IReadOnlyList<ReadOnlyMemory<byte>> IssuerCrls { get; }

    /// <summary>
    /// Approximate size of the binary encoded trust list, to compare against a server's
    /// <c>MaxTrustListSize</c>: the entries plus a length prefix per entry and per list.
    /// </summary>
    public long ApproximateEncodedSize =>
        sizeof(uint)
        + Size(TrustedCertificates) + Size(TrustedCrls) + Size(IssuerCertificates) + Size(IssuerCrls);

    /// <summary>True when both trust lists contain the same entries, regardless of order.</summary>
    public bool ContentEquals(TrustListContent other)
    {
        ArgumentNullException.ThrowIfNull(other);
        return SameSet(TrustedCertificates, other.TrustedCertificates)
            && SameSet(TrustedCrls, other.TrustedCrls)
            && SameSet(IssuerCertificates, other.IssuerCertificates)
            && SameSet(IssuerCrls, other.IssuerCrls);
    }

    /// <summary>
    /// True when this trust list, read from a server, has the content of <paramref name="desired"/>.
    /// Issuer certificates and CRLs that <paramref name="desired"/> lists as trusted are ignored: they add no
    /// trust. Some servers file the issuer chain passed to UpdateCertificate under the issuers, so that a
    /// strict comparison would rewrite the trust list after every renewal.
    /// </summary>
    internal bool Matches(TrustListContent desired)
    {
        ArgumentNullException.ThrowIfNull(desired);
        return ContentEquals(desired) || new TrustListContent(
            TrustedCertificates,
            TrustedCrls,
            WithoutRedundant(IssuerCertificates, desired.TrustedCertificates, desired.IssuerCertificates),
            WithoutRedundant(IssuerCrls, desired.TrustedCrls, desired.IssuerCrls)).ContentEquals(desired);

        static IEnumerable<ReadOnlyMemory<byte>> WithoutRedundant(
            IReadOnlyList<ReadOnlyMemory<byte>> entries, IReadOnlyList<ReadOnlyMemory<byte>> trusted, IReadOnlyList<ReadOnlyMemory<byte>> wanted) =>
            entries.Where(e => wanted.Any(w => w.Span.SequenceEqual(e.Span)) || !trusted.Any(t => t.Span.SequenceEqual(e.Span)));
    }

    /// <summary>
    /// The earliest next update of all CRLs in the trust list; null when there is no CRL with a next update.
    /// CRLs that cannot be parsed are ignored.
    /// </summary>
    public DateTimeOffset? EarliestCrlNextUpdate() => EarliestExpiringCrl()?.NextUpdate;

    /// <summary>The CRL with the earliest next update; null when there is none. CRLs that cannot be parsed are ignored.</summary>
    internal CertificateRevocationList? EarliestExpiringCrl()
    {
        CertificateRevocationList? earliest = null;
        foreach (var entry in TrustedCrls.Concat(IssuerCrls))
        {
            try
            {
                var crl = CertificateRevocationList.Parse(entry);
                if (crl.NextUpdate is { } next && (earliest is null || next < earliest.NextUpdate))
                {
                    earliest = crl;
                }
            }
            catch (System.Security.Cryptography.CryptographicException)
            {
                // Not a CRL the core can read; the server decides how to treat it.
            }
        }

        return earliest;
    }

    private static long Size(IReadOnlyList<ReadOnlyMemory<byte>> entries) =>
        sizeof(int) + entries.Sum(e => (long)e.Length + sizeof(int));

    private static ReadOnlyMemory<byte>[] Distinct(IEnumerable<ReadOnlyMemory<byte>> entries)
    {
        ArgumentNullException.ThrowIfNull(entries);
        var result = new List<ReadOnlyMemory<byte>>();
        foreach (var entry in entries)
        {
            if (!result.Exists(e => e.Span.SequenceEqual(entry.Span)))
            {
                result.Add(entry);
            }
        }

        return [.. result];
    }

    private static bool SameSet(IReadOnlyList<ReadOnlyMemory<byte>> left, IReadOnlyList<ReadOnlyMemory<byte>> right) =>
        left.Count == right.Count
        && left.All(l => right.Any(r => r.Span.SequenceEqual(l.Span)));
}

/// <summary>
/// Composes the trust list a server should get from CA certificates, their CRLs and additional entries.
/// </summary>
public sealed class TrustListBuilder
{
    private readonly List<ReadOnlyMemory<byte>> _trustedCertificates = [];
    private readonly List<ReadOnlyMemory<byte>> _trustedCrls = [];
    private readonly List<ReadOnlyMemory<byte>> _issuerCertificates = [];
    private readonly List<ReadOnlyMemory<byte>> _issuerCrls = [];

    /// <summary>Trusts a CA together with its current CRL. OPC UA servers expect a CRL for every CA.</summary>
    public TrustListBuilder AddTrustedCertificateAuthority(X509Certificate2 certificate, CertificateRevocationList crl)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        ArgumentNullException.ThrowIfNull(crl);
        _trustedCertificates.Add(certificate.RawData);
        _trustedCrls.Add(crl.RawData);
        return this;
    }

    /// <summary>Trusts an individual certificate, for example a peer outside the PKI.</summary>
    public TrustListBuilder AddTrustedCertificate(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        _trustedCertificates.Add(certificate.RawData);
        return this;
    }

    /// <summary>Adds an untrusted intermediate CA that completes chains, together with its CRL.</summary>
    public TrustListBuilder AddIssuer(X509Certificate2 certificate, CertificateRevocationList crl)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        ArgumentNullException.ThrowIfNull(crl);
        _issuerCertificates.Add(certificate.RawData);
        _issuerCrls.Add(crl.RawData);
        return this;
    }

    /// <summary>Creates the trust list.</summary>
    public TrustListContent Build() => new(_trustedCertificates, _trustedCrls, _issuerCertificates, _issuerCrls);
}
