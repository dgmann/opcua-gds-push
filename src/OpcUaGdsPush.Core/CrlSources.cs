using System.Collections.Concurrent;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using OpcUaGdsPush.Internal;

namespace OpcUaGdsPush;

/// <summary>
/// Supplies the current CRL of a CA certificate for the trust list.
/// </summary>
public interface ICrlSource
{
    /// <summary>Returns a CRL issued and signed by <paramref name="issuer"/> that has not passed its next update.</summary>
    /// <exception cref="GdsPushException">Kind <see cref="GdsPushErrorKind.CrlUnavailable"/> when no valid CRL is available.</exception>
    ValueTask<CertificateRevocationList> GetCrlAsync(X509Certificate2 issuer, CancellationToken cancellationToken = default);
}

/// <summary>Settings for <see cref="CdpCrlSource"/>.</summary>
public sealed record CdpCrlSourceOptions
{
    /// <summary>
    /// A cached CRL is fetched again this long before its next update, but at most a fifth of its
    /// validity period before. Default: one day.
    /// </summary>
    public TimeSpan RefreshMargin { get; init; } = TimeSpan.FromDays(1);
}

/// <summary>
/// Fetches CRLs over HTTP from CRL distribution points. Works with any CA that publishes its CRL
/// over HTTP, without backend-specific code.
/// </summary>
/// <remarks>
/// <para>
/// The URL of a CA's own CRL is in the CRL distribution point extension of the certificates the CA
/// issued; the extension in the CA certificate itself points to the CRL of the parent CA, and a root
/// usually has none. Register the URLs with <see cref="AddDistributionPoints(X509Certificate2)"/> for a
/// certificate issued by the CA, for example the client certificate or a newly issued server
/// certificate, or with <see cref="AddDistributionPoints(X500DistinguishedName, IEnumerable{Uri})"/>.
/// The distribution points of the CA certificate are tried as well.
/// </para>
/// <para>
/// A CRL is used only when the CA signed it and its next update has not passed. CRLs are cached
/// until <see cref="CdpCrlSourceOptions.RefreshMargin"/> before their next update, or until four fifths
/// of their validity period for short-lived CRLs. If fetching fails,
/// the cached CRL is returned as long as it is still valid.
/// </para>
/// </remarks>
public sealed partial class CdpCrlSource : ICrlSource
{
    private readonly HttpClient _httpClient;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger _logger;
    private readonly CdpCrlSourceOptions _options;
    private readonly ConcurrentDictionary<string, CertificateRevocationList> _cache = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, ConcurrentDictionary<string, byte>> _distributionPoints = new(StringComparer.Ordinal);

    /// <summary>Creates a CRL source.</summary>
    public CdpCrlSource(
        HttpClient httpClient,
        CdpCrlSourceOptions? options = null,
        TimeProvider? timeProvider = null,
        ILogger<CdpCrlSource>? logger = null)
    {
        ArgumentNullException.ThrowIfNull(httpClient);
        _httpClient = httpClient;
        _options = options ?? new CdpCrlSourceOptions();
        _timeProvider = timeProvider ?? TimeProvider.System;
        _logger = logger ?? NullLogger<CdpCrlSource>.Instance;
    }

    /// <summary>Registers the CRL distribution points of a certificate as sources for the CRL of its issuer.</summary>
    public void AddDistributionPoints(X509Certificate2 issuedCertificate)
    {
        ArgumentNullException.ThrowIfNull(issuedCertificate);
        var uris = X509Asn1.GetCrlDistributionPointUris(issuedCertificate)
            .Select(u => Uri.TryCreate(u, UriKind.Absolute, out var uri) ? uri : null)
            .OfType<Uri>();
        AddDistributionPoints(issuedCertificate.IssuerName, uris);
    }

    /// <summary>Registers URLs where the CRL of the CA with the given subject is published.</summary>
    public void AddDistributionPoints(X500DistinguishedName issuer, IEnumerable<Uri> uris)
    {
        ArgumentNullException.ThrowIfNull(issuer);
        ArgumentNullException.ThrowIfNull(uris);
        var known = _distributionPoints.GetOrAdd(NameKey(issuer), _ => new(StringComparer.Ordinal));
        foreach (var uri in uris.Where(IsHttp))
        {
            known.TryAdd(uri.AbsoluteUri, 0);
        }
    }

    /// <inheritdoc />
    public async ValueTask<CertificateRevocationList> GetCrlAsync(X509Certificate2 issuer, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(issuer);
        var now = _timeProvider.GetUtcNow();
        var key = issuer.Thumbprint;

        _cache.TryGetValue(key, out var cached);
        if (cached?.NextUpdate is { } cachedNextUpdate
            && now < CertificateRevocationList.RefreshAt(cached.ThisUpdate, cachedNextUpdate, _options.RefreshMargin))
        {
            return cached;
        }

        var registered = _distributionPoints.TryGetValue(NameKey(issuer.SubjectName), out var known) ? known.Keys.Order(StringComparer.Ordinal).ToList() : [];
        var own = X509Asn1.GetCrlDistributionPointUris(issuer)
            .Where(u => Uri.TryCreate(u, UriKind.Absolute, out var uri) && IsHttp(uri));
        var uris = registered.Concat(own).Distinct(StringComparer.Ordinal).ToList();
        if (uris.Count == 0)
        {
            LogNoDistributionPoint(_logger, issuer.Subject);
        }

        foreach (var uri in uris)
        {
            var crl = await TryFetchAsync(uri, issuer, now, cancellationToken).ConfigureAwait(false);
            if (crl is not null)
            {
                _cache[key] = crl;
                return crl;
            }
        }

        if (cached?.NextUpdate is { } fallbackNextUpdate && now < fallbackNextUpdate)
        {
            LogUsingCachedCrl(_logger, issuer.Subject, fallbackNextUpdate);
            return cached;
        }

        throw new GdsPushException(
            GdsPushErrorKind.CrlUnavailable,
            uris.Count == 0
                ? $"No CRL distribution point is known for the CA '{issuer.Subject}'. It is taken from certificates the CA issued, such as the operator's client certificate, or can be configured."
                : $"No valid CRL could be fetched for the CA '{issuer.Subject}'.");
    }

    private async Task<CertificateRevocationList?> TryFetchAsync(
        string uri, X509Certificate2 issuer, DateTimeOffset now, CancellationToken cancellationToken)
    {
        try
        {
            var data = await _httpClient.GetByteArrayAsync(new Uri(uri), cancellationToken).ConfigureAwait(false);
            var crl = CertificateRevocationList.Parse(data);
            if (!crl.IsIssuedBy(issuer))
            {
                LogCrlRejected(_logger, uri, "it is not signed by the CA");
                return null;
            }

            if (crl.NextUpdate is not { } nextUpdate || nextUpdate <= now)
            {
                LogCrlRejected(_logger, uri, "its next update is missing or has passed");
                return null;
            }

            return crl;
        }
        catch (Exception ex) when (
            ex is HttpRequestException or CryptographicException or AsnContentException
            || (ex is TaskCanceledException && !cancellationToken.IsCancellationRequested))
        {
            LogFetchFailed(_logger, uri, ex);
            return null;
        }
    }

    private static string NameKey(X500DistinguishedName name) => Convert.ToHexString(name.RawData);

    private static bool IsHttp(Uri uri) => uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps;

    [LoggerMessage(Level = LogLevel.Warning, Message = "No CRL distribution point is known for the CA '{Subject}'.")]
    private static partial void LogNoDistributionPoint(ILogger logger, string subject);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Using the cached CRL of '{Subject}', valid until {NextUpdate}, because no fresh CRL could be fetched.")]
    private static partial void LogUsingCachedCrl(ILogger logger, string subject, DateTimeOffset nextUpdate);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Ignoring the CRL from {Uri} because {Reason}.")]
    private static partial void LogCrlRejected(ILogger logger, string uri, string reason);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Fetching the CRL from {Uri} failed.")]
    private static partial void LogFetchFailed(ILogger logger, string uri, Exception exception);
}
