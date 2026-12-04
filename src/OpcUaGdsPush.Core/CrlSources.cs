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
    /// <summary>A cached CRL is fetched again this long before its next update. Default: one day.</summary>
    public TimeSpan RefreshMargin { get; init; } = TimeSpan.FromDays(1);
}

/// <summary>
/// Fetches CRLs over HTTP from the CRL distribution points of the CA certificate. Works with any CA
/// that publishes its CRL there, without backend-specific code.
/// </summary>
/// <remarks>
/// A CRL is used only when the CA signed it and its next update has not passed. CRLs are cached
/// until <see cref="CdpCrlSourceOptions.RefreshMargin"/> before their next update. If fetching fails,
/// the cached CRL is returned as long as it is still valid.
/// </remarks>
public sealed partial class CdpCrlSource : ICrlSource
{
    private readonly HttpClient _httpClient;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger _logger;
    private readonly CdpCrlSourceOptions _options;
    private readonly ConcurrentDictionary<string, CertificateRevocationList> _cache = new(StringComparer.Ordinal);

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

    /// <inheritdoc />
    public async ValueTask<CertificateRevocationList> GetCrlAsync(X509Certificate2 issuer, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(issuer);
        var now = _timeProvider.GetUtcNow();
        var key = issuer.Thumbprint;

        _cache.TryGetValue(key, out var cached);
        if (cached?.NextUpdate is { } cachedNextUpdate && now < cachedNextUpdate - _options.RefreshMargin)
        {
            return cached;
        }

        var uris = X509Asn1.GetCrlDistributionPointUris(issuer)
            .Where(u => Uri.TryCreate(u, UriKind.Absolute, out var uri) && (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps))
            .ToList();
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
                ? $"The CA '{issuer.Subject}' has no HTTP CRL distribution point."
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

    [LoggerMessage(Level = LogLevel.Warning, Message = "The CA '{Subject}' has no HTTP CRL distribution point.")]
    private static partial void LogNoDistributionPoint(ILogger logger, string subject);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Using the cached CRL of '{Subject}', valid until {NextUpdate}, because no fresh CRL could be fetched.")]
    private static partial void LogUsingCachedCrl(ILogger logger, string subject, DateTimeOffset nextUpdate);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Ignoring the CRL from {Uri} because {Reason}.")]
    private static partial void LogCrlRejected(ILogger logger, string uri, string reason);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Fetching the CRL from {Uri} failed.")]
    private static partial void LogFetchFailed(ILogger logger, string uri, Exception exception);
}
