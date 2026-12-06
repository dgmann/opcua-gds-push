using System.Security.Cryptography.X509Certificates;
using System.Text;
using k8s.Models;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using OpcUaGdsPush.Operator.Entities;

namespace OpcUaGdsPush.Operator.Reconciliation;

/// <summary>
/// Brings one <see cref="V1Alpha1OpcUaServer"/> to its desired state: decides with the renewal policy,
/// runs the core workflow and computes the new status. Writing the status and publishing events is
/// left to the controller, so this class runs without Kubernetes in tests.
/// </summary>
internal sealed partial class OpcUaServerReconciler(
    IPushSessionFactory sessions,
    ISignerFactory signers,
    ICrlSource crlSource,
    IClientIdentityProvider clientIdentity,
    IClusterResources resources,
    IOptions<OperatorOptions> options,
    TimeProvider timeProvider,
    ILogger<OpcUaServerReconciler> logger)
{
    public const string ConditionReady = "Ready";
    public const string ConditionReachable = "Reachable";
    public const string ConditionCertificateIssued = "CertificateIssued";
    public const string ConditionTrustListCurrent = "TrustListCurrent";

    private static readonly TimeSpan MinRequeue = TimeSpan.FromMinutes(1);
    private static readonly TimeSpan MaxBackoff = TimeSpan.FromHours(1);
    private static readonly TimeSpan InvalidConfigurationRetry = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan MaxCrlRetry = TimeSpan.FromHours(1);

    public async Task<ReconcileOutcome> ReconcileAsync(V1Alpha1OpcUaServer server, CancellationToken cancellationToken)
    {
        var status = server.Status;
        var generation = server.Metadata.Generation;
        status.ObservedGeneration = generation;
        var now = timeProvider.GetUtcNow();
        var events = new List<OperatorEvent>();

        if (server.Spec.Disabled)
        {
            SetCondition(status, ConditionReady, false, "Disabled", "Certificate management is disabled.", generation, now);
            status.NextEvaluation = null;
            return new ReconcileOutcome(status, null, events);
        }

        try
        {
            var spec = server.Spec;
            var ns = server.Namespace();
            var name = server.Name();
            var profile = SpecConversion.ToProfile(spec);
            var profileHash = SpecConversion.ProfileHash(spec);
            var policy = new RenewalPolicy(new RenewalPolicyOptions { RenewAfterFraction = SpecConversion.RenewAfterFraction(spec) });

            var cas = await LoadCertificatesAsync(ns, spec.TrustList.CaBundleRef, "CA bundle", cancellationToken).ConfigureAwait(false);
            var additional = spec.TrustList.AdditionalCertificatesRef is { } additionalRef
                ? await LoadCertificatesAsync(ns, additionalRef, "additional certificates", cancellationToken).ConfigureAwait(false)
                : [];
            try
            {
                if (spec.TrustList.Crls)
                {
                    await RegisterDistributionPointsAsync(spec, cas, cancellationToken).ConfigureAwait(false);
                }

                var crls = new List<CertificateRevocationList>();
                var builder = new TrustListBuilder();
                foreach (var ca in cas)
                {
                    if (spec.TrustList.Crls)
                    {
                        var crl = await crlSource.GetCrlAsync(ca, cancellationToken).ConfigureAwait(false);
                        crls.Add(crl);
                        builder.AddTrustedCertificateAuthority(ca, crl);
                    }
                    else
                    {
                        builder.AddTrustedCertificate(ca);
                    }
                }

                foreach (var certificate in additional)
                {
                    builder.AddTrustedCertificate(certificate);
                }

                var trustList = builder.Build();
                var trustListHash = SpecConversion.TrustListHash(trustList);
                var target = await BuildTargetAsync(server, cas, crls, cancellationToken).ConfigureAwait(false);

                var state = new RenewalState
                {
                    CertificateNotBefore = status.Certificate?.NotBefore is { } notBefore ? Utc(notBefore) : null,
                    CertificateNotAfter = status.Certificate?.NotAfter is { } notAfter ? Utc(notAfter) : null,
                    CrlNextUpdate = status.TrustList?.CrlNextUpdate is { } crlNextUpdate ? Utc(crlNextUpdate) : null,
                    CrlThisUpdate = status.TrustList?.CrlThisUpdate is { } crlThisUpdate ? Utc(crlThisUpdate) : null,
                    ProfileChanged = status.Certificate is not null && status.Certificate.ProfileHash != profileHash,
                };
                var decision = policy.Evaluate(state, now);
                var trustListChanged = status.TrustList?.ContentHash != trustListHash;
                var manual = !string.IsNullOrEmpty(spec.RenewRequest) && spec.RenewRequest != status.RenewRequest;
                var reason = manual ? "manual request" : decision.Reason.ToString();

                var signer = signers.Create(server);
                try
                {
                    var renewal = new CertificateRenewal(sessions, signer, timeProvider: timeProvider);
                    if (decision.CertificateRenewalDue || manual)
                    {
                        if (logger.IsEnabled(LogLevel.Information))
                        {
                            LogRenewing(logger, ns, name, reason);
                        }
                        using var result = await renewal.RenewAsync(target, profile, trustList, cancellationToken).ConfigureAwait(false);
                        status.Certificate = ToStatus(result.Certificate, result.AppliedAt, profileHash);
                        (crlSource as CdpCrlSource)?.AddDistributionPoints(result.Certificate);
                        RecordTrustList(status, result.TrustList, trustListHash, trustList, now);
                        status.RenewRequest = spec.RenewRequest;
                        events.Add(new OperatorEvent(
                            "CertificateIssued",
                            $"Activated certificate {status.Certificate.Fingerprint[..16]}, valid until {status.Certificate.NotAfter:O} ({reason})."));
                        if (result.TrustList.Updated)
                        {
                            events.Add(new OperatorEvent("TrustListUpdated", $"Applied a trust list with {trustList.TrustedCertificates.Count} certificates and {trustList.TrustedCrls.Count} CRLs."));
                        }
                    }
                    else if (trustListChanged || decision.TrustListUpdateDue)
                    {
                        var result = await renewal.UpdateTrustListAsync(target, trustList, cancellationToken).ConfigureAwait(false);
                        RecordTrustList(status, result, trustListHash, trustList, now);
                        if (result.Updated)
                        {
                            events.Add(new OperatorEvent("TrustListUpdated", $"Applied a trust list with {trustList.TrustedCertificates.Count} certificates and {trustList.TrustedCrls.Count} CRLs."));
                        }
                    }
                }
                finally
                {
                    (signer as IDisposable)?.Dispose();
                }

                SetCondition(status, ConditionReachable, true, "Connected", "The server accepted the push session.", generation, now);
                SetCondition(status, ConditionCertificateIssued, true, "Issued", $"Certificate valid until {status.Certificate!.NotAfter:O}.", generation, now);
                SetCondition(status, ConditionTrustListCurrent, true, "Applied", "The trust list matches the CA bundle and current CRLs.", generation, now);
                SetCondition(status, ConditionReady, true, "Ready", "Certificate and trust list are current.", generation, now);
                status.Failures = 0;

                var next = policy.Evaluate(new RenewalState
                {
                    CertificateNotBefore = Utc(status.Certificate.NotBefore),
                    CertificateNotAfter = Utc(status.Certificate.NotAfter),
                    CrlNextUpdate = status.TrustList?.CrlNextUpdate is { } nextCrl ? Utc(nextCrl) : null,
                    CrlThisUpdate = status.TrustList?.CrlThisUpdate is { } issuedCrl ? Utc(issuedCrl) : null,
                }, now);
                var requeue = next is { Reason: RenewalReason.CrlExpiring } && status.TrustList?.CrlNextUpdate is { } expiring
                    // The pushed CRL is still due for a refresh: the CA has not published a newer one yet.
                    // Ask again after a tenth of its remaining validity instead of every minute.
                    ? Clamp((Utc(expiring) - now) / 10, MinRequeue, MaxCrlRetry)
                    : Clamp(next.NextEvaluation - now, MinRequeue, options.Value.MaxRequeueInterval);
                status.NextEvaluation = (now + requeue).UtcDateTime;
                return new ReconcileOutcome(status, requeue, events);
            }
            finally
            {
                foreach (var certificate in cas.Concat(additional))
                {
                    certificate.Dispose();
                }
            }
        }
        // The core rejects a profile it cannot request, for example a subject with attributes OPC UA does not accept.
        catch (Exception ex) when (ex is InvalidConfigurationException or ArgumentException { ParamName: "profile" })
        {
            status.Failures++;
            SetCondition(status, ConditionReady, false, "InvalidConfiguration", ex.Message, generation, now);
            events.Add(new OperatorEvent("InvalidConfiguration", ex.Message, Warning: true));
            status.NextEvaluation = (now + InvalidConfigurationRetry).UtcDateTime;
            return new ReconcileOutcome(status, InvalidConfigurationRetry, events);
        }
        catch (GdsPushException ex)
        {
            status.Failures++;
            var reason = ex.Kind.ToString();
            var condition = ex.Kind switch
            {
                GdsPushErrorKind.Unreachable or GdsPushErrorKind.AccessDenied or GdsPushErrorKind.ServerUntrusted
                    or GdsPushErrorKind.TransactionPending => ConditionReachable,
                GdsPushErrorKind.CrlUnavailable or GdsPushErrorKind.TrustListTooLarge => ConditionTrustListCurrent,
                _ => ConditionCertificateIssued,
            };
            SetCondition(status, condition, false, reason, ex.Message, generation, now);
            SetCondition(status, ConditionReady, false, reason, ex.Message, generation, now);
            events.Add(new OperatorEvent(reason, ex.Message, Warning: true));
            LogFailed(logger, server.Namespace(), server.Name(), ex.Kind, ex);

            var backoff = ex.Kind == GdsPushErrorKind.TransactionPending
                ? MinRequeue
                : Clamp(TimeSpan.FromMinutes(Math.Pow(2, Math.Min(status.Failures - 1, 10))), MinRequeue, MaxBackoff);
            status.NextEvaluation = (now + backoff).UtcDateTime;
            return new ReconcileOutcome(status, backoff, events);
        }
    }

    internal static void SetCondition(
        OpcUaServerStatus status, string type, bool value, string reason, string message, long? generation, DateTimeOffset now)
    {
        var text = value ? "True" : "False";
        var existing = status.Conditions.FirstOrDefault(c => c.Type == type);
        if (existing is null)
        {
            status.Conditions.Add(new V1Condition
            {
                Type = type,
                Status = text,
                Reason = reason,
                Message = message,
                LastTransitionTime = now.UtcDateTime,
                ObservedGeneration = generation,
            });
            return;
        }

        if (existing.Status != text)
        {
            existing.LastTransitionTime = now.UtcDateTime;
        }

        existing.Status = text;
        existing.Reason = reason;
        existing.Message = message;
        existing.ObservedGeneration = generation;
    }

    /// <summary>
    /// A CA publishes the URL of its CRL in the certificates it issues, not in its own certificate. Learn
    /// it from the operator's client certificate, which usually comes from the same CA, and take
    /// configured URLs for the others.
    /// </summary>
    private async Task RegisterDistributionPointsAsync(OpcUaServerSpec spec, List<X509Certificate2> cas, CancellationToken cancellationToken)
    {
        if (crlSource is not CdpCrlSource cdp)
        {
            return;
        }

        cdp.AddDistributionPoints((await clientIdentity.GetIdentityAsync(cancellationToken).ConfigureAwait(false)).Certificate);
        var configured = new List<Uri>();
        foreach (var url in spec.TrustList.CrlDistributionPoints)
        {
            configured.Add(Uri.TryCreate(url, UriKind.Absolute, out var uri) && (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps)
                ? uri
                : throw new InvalidConfigurationException($"'{url}' is not an HTTP URL."));
        }

        foreach (var ca in cas)
        {
            cdp.AddDistributionPoints(ca.SubjectName, configured);
        }
    }

    private async Task<PushTarget> BuildTargetAsync(
        V1Alpha1OpcUaServer server, List<X509Certificate2> cas, List<CertificateRevocationList> crls, CancellationToken cancellationToken)
    {
        var secretName = server.Spec.CredentialsSecretRef.Name;
        var userName = await resources.GetValueAsync("Secret", server.Namespace(), secretName, "username", cancellationToken).ConfigureAwait(false);
        var password = await resources.GetValueAsync("Secret", server.Namespace(), secretName, "password", cancellationToken).ConfigureAwait(false);
        if (userName is null || password is null)
        {
            throw new InvalidConfigurationException($"Secret '{secretName}' with the keys 'username' and 'password' was not found.");
        }

        if (!Uri.TryCreate(server.Spec.EndpointUrl, UriKind.Absolute, out var endpoint))
        {
            throw new InvalidConfigurationException($"'{server.Spec.EndpointUrl}' is not a valid endpoint URL.");
        }

        try
        {
            return new PushTarget
            {
                EndpointUrl = endpoint,
                Credentials = new PushCredentials(Encoding.UTF8.GetString(userName), Encoding.UTF8.GetString(password)),
                ServerTrust = ServerTrust.Create(cas, crls, server.Spec.BootstrapFingerprints),
            };
        }
        catch (ArgumentException ex)
        {
            throw new InvalidConfigurationException(ex.Message);
        }
    }

    private async Task<List<X509Certificate2>> LoadCertificatesAsync(
        string ns, KeyReference reference, string what, CancellationToken cancellationToken)
    {
        var source = $"{what} {reference.Kind} '{reference.Name}' key '{reference.Key}'";
        var pem = await resources.GetValueAsync(reference.Kind, ns, reference.Name, reference.Key, cancellationToken).ConfigureAwait(false)
            ?? throw new InvalidConfigurationException($"The {source} was not found.");
        return SpecConversion.ParsePemCertificates(pem, source);
    }

    private static void RecordTrustList(
        OpcUaServerStatus status, TrustListUpdateResult result, string hash, TrustListContent trustList, DateTimeOffset now)
    {
        status.TrustList = new TrustListStatus
        {
            ContentHash = hash,
            TrustedCertificates = trustList.TrustedCertificates.Count,
            CrlNextUpdate = result.CrlNextUpdate?.UtcDateTime,
            CrlThisUpdate = result.CrlThisUpdate?.UtcDateTime,
            AppliedAt = result.Updated || status.TrustList is null ? now.UtcDateTime : status.TrustList.AppliedAt,
        };
    }

    private static CertificateStatus ToStatus(X509Certificate2 certificate, DateTimeOffset appliedAt, string profileHash) => new()
    {
        SerialNumber = certificate.SerialNumber,
        Fingerprint = ServerTrust.Fingerprint(certificate.RawData),
        Issuer = certificate.Issuer,
        NotBefore = certificate.NotBefore.ToUniversalTime(),
        NotAfter = certificate.NotAfter.ToUniversalTime(),
        AppliedAt = appliedAt.UtcDateTime,
        ProfileHash = profileHash,
    };

    private static DateTimeOffset Utc(DateTime value) => new(DateTime.SpecifyKind(value.ToUniversalTime(), DateTimeKind.Utc));

    private static TimeSpan Clamp(TimeSpan value, TimeSpan min, TimeSpan max) => value < min ? min : value > max ? max : value;

    [LoggerMessage(Level = LogLevel.Information, Message = "Renewing the certificate of {Namespace}/{Name}: {Reason}.")]
    private static partial void LogRenewing(ILogger logger, string @namespace, string name, string reason);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Reconciling {Namespace}/{Name} failed: {Kind}.")]
    private static partial void LogFailed(ILogger logger, string @namespace, string name, GdsPushErrorKind kind, Exception exception);
}
