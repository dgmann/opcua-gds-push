using System.Diagnostics;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using OpcUaGdsPush.Internal;

namespace OpcUaGdsPush;

/// <summary>Settings for <see cref="CertificateRenewal"/>.</summary>
public sealed record CertificateRenewalOptions
{
    /// <summary>How long to wait for the signer. Default: 5 minutes.</summary>
    public TimeSpan SignerTimeout { get; init; } = TimeSpan.FromMinutes(5);

    /// <summary>Allowed difference between requested and issued lifetime. Default: 1 hour.</summary>
    public TimeSpan LifetimeTolerance { get; init; } = TimeSpan.FromHours(1);
}

/// <summary>Result of a trust list update.</summary>
/// <param name="Updated">True when the trust list was written and applied; false when it was already current.</param>
/// <param name="TrustList">The trust list now applied on the server.</param>
/// <param name="CrlNextUpdate">Earliest next update of the CRLs in the trust list.</param>
/// <param name="CrlThisUpdate">Issue time of the CRL with that next update; pass it to <see cref="RenewalState.CrlThisUpdate"/>.</param>
public sealed record TrustListUpdateResult(
    bool Updated, TrustListContent TrustList, DateTimeOffset? CrlNextUpdate, DateTimeOffset? CrlThisUpdate = null);

/// <summary>Result of a certificate renewal. Owns the certificates.</summary>
public sealed class RenewalResult : IDisposable
{
    internal RenewalResult(SigningResult signed, TrustListUpdateResult trustList, DateTimeOffset appliedAt)
    {
        Certificate = signed.Certificate;
        IssuerChain = signed.IssuerChain;
        TrustList = trustList;
        AppliedAt = appliedAt;
    }

    /// <summary>The certificate that is now active on the server.</summary>
    public X509Certificate2 Certificate { get; }

    /// <summary>Issuer chain returned by the signer.</summary>
    public IReadOnlyList<X509Certificate2> IssuerChain { get; }

    /// <summary>Outcome of the trust list transaction that ran first.</summary>
    public TrustListUpdateResult TrustList { get; }

    /// <summary>Time of the successful <c>ApplyChanges</c> of the certificate.</summary>
    public DateTimeOffset AppliedAt { get; }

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

/// <summary>
/// The push workflow of OPC 10000-12 in two transactions: first the trust list, then the certificate.
/// See <c>docs/adr/0001-stack-2.0-push.md</c>.
/// </summary>
/// <remarks>
/// <para>
/// The trust list transaction runs only when the server's trust list differs from the desired one.
/// The certificate transaction creates a CSR with a new key, has it signed, validates the result
/// against the trust anchors of the desired trust list and pushes it. Any failure before
/// <c>ApplyChanges</c> cancels the staged changes. After every <c>ApplyChanges</c> the workflow opens
/// a new session; the last one checks that the new certificate is active.
/// </para>
/// <para>
/// The <see cref="PushTarget.ServerTrust"/> must accept the new server certificate, which means it
/// has to contain the issuing CA. A pinned fingerprint only covers the certificate before the push.
/// </para>
/// </remarks>
public sealed partial class CertificateRenewal
{
    private readonly IPushSessionFactory _sessions;
    private readonly ICertificateSigner _signer;
    private readonly CertificateRenewalOptions _options;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger _logger;

    /// <summary>Creates the workflow.</summary>
    public CertificateRenewal(
        IPushSessionFactory sessions,
        ICertificateSigner signer,
        CertificateRenewalOptions? options = null,
        TimeProvider? timeProvider = null,
        ILogger<CertificateRenewal>? logger = null)
    {
        ArgumentNullException.ThrowIfNull(sessions);
        ArgumentNullException.ThrowIfNull(signer);
        _sessions = sessions;
        _signer = signer;
        _options = options ?? new CertificateRenewalOptions();
        _timeProvider = timeProvider ?? TimeProvider.System;
        _logger = logger ?? NullLogger<CertificateRenewal>.Instance;
    }

    /// <summary>Brings the server's trust list to the desired content, if it differs.</summary>
    /// <exception cref="GdsPushException">The update failed; staged changes were cancelled.</exception>
    public async Task<TrustListUpdateResult> UpdateTrustListAsync(
        PushTarget target, TrustListContent trustList, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(trustList);
        using var activity = GdsPushDiagnostics.ActivitySource.StartActivity("OpcUaGdsPush.UpdateTrustList");
        activity?.SetTag("server.address", target.EndpointUrl.Host);
        try
        {
            var result = await UpdateTrustListCoreAsync(target, trustList, cancellationToken).ConfigureAwait(false);
            GdsPushDiagnostics.TrustListUpdates.Add(1, new KeyValuePair<string, object?>("outcome", result.Updated ? "updated" : "unchanged"));
            return result;
        }
        catch (GdsPushException ex)
        {
            GdsPushDiagnostics.TrustListUpdates.Add(1, new KeyValuePair<string, object?>("outcome", ex.Kind.ToString()));
            activity?.SetStatus(ActivityStatusCode.Error, ex.Kind.ToString());
            throw;
        }
    }

    /// <summary>
    /// Updates the trust list if needed and then issues and activates a new certificate for the profile.
    /// </summary>
    /// <param name="target">The server.</param>
    /// <param name="profile">The certificate to request.</param>
    /// <param name="trustList">
    /// The desired trust list. Its trusted certificates are the trust anchors for validating the issued certificate.
    /// </param>
    /// <param name="cancellationToken">Cancels the workflow; staged changes are cancelled on the server.</param>
    /// <exception cref="ArgumentException">
    /// The subject of the profile cannot be requested: OPC UA servers accept only the attributes CN, O, OU, L,
    /// ST, C and DC, one value per component.
    /// </exception>
    /// <exception cref="GdsPushException">The renewal failed; the server keeps its previous certificate.</exception>
    public async Task<RenewalResult> RenewAsync(
        PushTarget target, CertificateProfile profile, TrustListContent trustList, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(profile);
        ArgumentNullException.ThrowIfNull(trustList);
        try
        {
            SubjectNames.ToOpcUaFormat(profile.Subject);
        }
        catch (ArgumentException ex)
        {
            throw new ArgumentException($"The subject of the profile is invalid: {ex.Message}", nameof(profile), ex);
        }

        using var activity = GdsPushDiagnostics.ActivitySource.StartActivity("OpcUaGdsPush.RenewCertificate");
        activity?.SetTag("server.address", target.EndpointUrl.Host);
        activity?.SetTag("opcua_gds_push.certificate_type", profile.CertificateType.ToString());
        var started = _timeProvider.GetTimestamp();
        try
        {
            var trustListResult = await UpdateTrustListCoreAsync(target, trustList, cancellationToken).ConfigureAwait(false);
            var signed = await PushCertificateAsync(target, profile, trustList, cancellationToken).ConfigureAwait(false);
            try
            {
                var appliedAt = _timeProvider.GetUtcNow();
                await VerifyAsync(target, profile.CertificateType, signed.Certificate, cancellationToken).ConfigureAwait(false);
                LogRenewed(_logger, target.EndpointUrl, signed.Certificate.Thumbprint, signed.Certificate.NotAfter);
                Record("renewed");
                return new RenewalResult(signed, trustListResult, appliedAt);
            }
            catch
            {
                signed.Dispose();
                throw;
            }
        }
        catch (GdsPushException ex)
        {
            Record(ex.Kind.ToString());
            activity?.SetStatus(ActivityStatusCode.Error, ex.Kind.ToString());
            throw;
        }

        void Record(string outcome)
        {
            var tag = new KeyValuePair<string, object?>("outcome", outcome);
            GdsPushDiagnostics.Renewals.Add(1, tag);
            GdsPushDiagnostics.RenewalDuration.Record(_timeProvider.GetElapsedTime(started).TotalSeconds, tag);
        }
    }

    private async Task<TrustListUpdateResult> UpdateTrustListCoreAsync(
        PushTarget target, TrustListContent desired, CancellationToken cancellationToken)
    {
        var earliestCrl = desired.EarliestExpiringCrl();
        var (crlNextUpdate, crlThisUpdate) = (earliestCrl?.NextUpdate, earliestCrl?.ThisUpdate);
        var session = await _sessions.OpenAsync(target, cancellationToken).ConfigureAwait(false);
        await using (session.ConfigureAwait(false))
        {
            var current = await session.ReadTrustListAsync(cancellationToken).ConfigureAwait(false);
            if (current.Matches(desired))
            {
                return new TrustListUpdateResult(false, desired, crlNextUpdate, crlThisUpdate);
            }

            await RunStagedAsync(session, async () =>
            {
                if (await session.WriteTrustListAsync(desired, cancellationToken).ConfigureAwait(false))
                {
                    await session.ApplyChangesAsync(cancellationToken).ConfigureAwait(false);
                }
            }).ConfigureAwait(false);
        }

        LogTrustListUpdated(_logger, target.EndpointUrl, desired.TrustedCertificates.Count, desired.TrustedCrls.Count);
        return new TrustListUpdateResult(true, desired, crlNextUpdate, crlThisUpdate);
    }

    private async Task<SigningResult> PushCertificateAsync(
        PushTarget target, CertificateProfile profile, TrustListContent trustList, CancellationToken cancellationToken)
    {
        var session = await _sessions.OpenAsync(target, cancellationToken).ConfigureAwait(false);
        await using (session.ConfigureAwait(false))
        {
            SigningResult? signed = null;
            await RunStagedAsync(session, async () =>
            {
                var csr = await session
                    .CreateSigningRequestAsync(profile.CertificateType, profile.Subject, regenerateKey: true, cancellationToken)
                    .ConfigureAwait(false);
                signed = await SignAsync(csr, profile, cancellationToken).ConfigureAwait(false);
                Validate(signed, csr, profile, trustList);

                if (await session.UpdateCertificateAsync(profile.CertificateType, signed.Certificate, signed.IssuerChain, cancellationToken)
                    .ConfigureAwait(false))
                {
                    await session.ApplyChangesAsync(cancellationToken).ConfigureAwait(false);
                }
            }, onFailure: () => signed?.Dispose()).ConfigureAwait(false);

            return signed!;
        }
    }

    private async Task<SigningResult> SignAsync(byte[] csr, CertificateProfile profile, CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(_options.SignerTimeout);
        try
        {
            return await _signer.SignAsync(new SigningRequest(csr, profile), timeout.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
        {
            throw new GdsPushException(
                GdsPushErrorKind.SignerTimeout, $"The signer did not answer within {_options.SignerTimeout}.", ex);
        }
        catch (Exception ex) when (ex is not GdsPushException and not OperationCanceledException)
        {
            throw new GdsPushException(GdsPushErrorKind.SignerRejected, $"The signer failed: {ex.Message}", ex);
        }
    }

    private void Validate(SigningResult signed, byte[] csr, CertificateProfile profile, TrustListContent trustList)
    {
        var anchors = trustList.TrustedCertificates.Select(c => X509CertificateLoader.LoadCertificate(c.Span)).ToList();
        try
        {
            var result = IssuedCertificateValidator.Validate(new IssuedCertificateCheck
            {
                Certificate = signed.Certificate,
                IssuerChain = signed.IssuerChain,
                Csr = csr,
                Profile = profile,
                TrustAnchors = anchors,
                Now = _timeProvider.GetUtcNow(),
                LifetimeTolerance = _options.LifetimeTolerance,
            });
            if (!result.IsValid)
            {
                throw new GdsPushException(
                    GdsPushErrorKind.ValidationFailed,
                    "The issued certificate is not valid for OPC UA: " + string.Join("; ", result.Failures.Select(f => f.Message)))
                {
                    ValidationFailures = result.Failures,
                };
            }
        }
        finally
        {
            foreach (var anchor in anchors)
            {
                anchor.Dispose();
            }
        }
    }

    /// <summary>
    /// Checks on a new session that the server has the new certificate. The certificate is looked up by its
    /// content, not by its type: some servers report the type from the key, for example RsaMin for any RSA
    /// certificate, instead of the type the certificate was pushed with.
    /// </summary>
    private async Task VerifyAsync(
        PushTarget target, CertificateType certificateType, X509Certificate2 expected, CancellationToken cancellationToken)
    {
        var session = await _sessions.OpenAsync(target, cancellationToken).ConfigureAwait(false);
        await using (session.ConfigureAwait(false))
        {
            var installed = await session.GetCertificatesAsync(cancellationToken).ConfigureAwait(false);
            var active = installed.FirstOrDefault(c => c.Certificate.Span.SequenceEqual(expected.RawData));
            if (active is null)
            {
                throw new GdsPushException(
                    GdsPushErrorKind.ApplyFailed,
                    "The server did not activate the new certificate after ApplyChanges.");
            }

            if (active.CertificateType != certificateType)
            {
                LogCertificateTypeDiffers(_logger, target.EndpointUrl, certificateType, active.CertificateTypeId);
            }
        }
    }

    private async Task RunStagedAsync(IPushSession session, Func<Task> stagedWork, Action? onFailure = null)
    {
        try
        {
            await stagedWork().ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is GdsPushException or OperationCanceledException)
        {
            onFailure?.Invoke();
            if (ex is not GdsPushException { Kind: GdsPushErrorKind.TransactionPending or GdsPushErrorKind.Unreachable })
            {
                await TryCancelAsync(session).ConfigureAwait(false);
            }

            throw;
        }
    }

    private async Task TryCancelAsync(IPushSession session)
    {
        try
        {
            // Cancellation of the caller must not prevent cleaning up the transaction.
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            await session.CancelChangesAsync(timeout.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is GdsPushException or OperationCanceledException)
        {
            // Closing the session discards the transaction as well.
            LogCancelFailed(_logger, ex);
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Updated the trust list of {EndpointUrl}: {Certificates} trusted certificates, {Crls} CRLs.")]
    private static partial void LogTrustListUpdated(ILogger logger, Uri endpointUrl, int certificates, int crls);

    [LoggerMessage(Level = LogLevel.Information, Message = "Renewed the certificate of {EndpointUrl}: thumbprint {Thumbprint}, valid until {NotAfter}.")]
    private static partial void LogRenewed(ILogger logger, Uri endpointUrl, string thumbprint, DateTime notAfter);

    [LoggerMessage(Level = LogLevel.Debug, Message = "{EndpointUrl} reports the new {CertificateType} certificate with the type {CertificateTypeId}.")]
    private static partial void LogCertificateTypeDiffers(ILogger logger, Uri endpointUrl, CertificateType certificateType, string certificateTypeId);

    [LoggerMessage(Level = LogLevel.Debug, Message = "CancelChanges failed; the transaction ends with the session.")]
    private static partial void LogCancelFailed(ILogger logger, Exception exception);
}
