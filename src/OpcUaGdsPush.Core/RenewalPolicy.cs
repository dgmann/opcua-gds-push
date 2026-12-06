namespace OpcUaGdsPush;

/// <summary>Settings for <see cref="RenewalPolicy"/>.</summary>
public sealed record RenewalPolicyOptions
{
    /// <summary>Fraction of the certificate lifetime after which it is renewed. Default: two thirds.</summary>
    public double RenewAfterFraction { get; init; } = 2.0 / 3.0;

    /// <summary>
    /// How long before a CRL's next update the trust list is refreshed, at most a fifth of the CRL's
    /// validity period when <see cref="RenewalState.CrlThisUpdate"/> is known. Default: one day.
    /// </summary>
    public TimeSpan CrlRefreshMargin { get; init; } = TimeSpan.FromDays(1);
}

/// <summary>What the consumer knows about a server's current state.</summary>
public sealed record RenewalState
{
    /// <summary>Validity start of the certificate installed by the last push; null if none was pushed.</summary>
    public DateTimeOffset? CertificateNotBefore { get; init; }

    /// <summary>Validity end of the certificate installed by the last push; null if none was pushed.</summary>
    public DateTimeOffset? CertificateNotAfter { get; init; }

    /// <summary>Earliest next update of the CRLs in the server's trust list; null if unknown.</summary>
    public DateTimeOffset? CrlNextUpdate { get; init; }

    /// <summary>
    /// Issue time of the CRL whose next update is <see cref="CrlNextUpdate"/>; null if unknown. It caps the
    /// refresh margin for short-lived CRLs; without it the full <see cref="RenewalPolicyOptions.CrlRefreshMargin"/> applies.
    /// </summary>
    public DateTimeOffset? CrlThisUpdate { get; init; }

    /// <summary>True when the desired profile differs from the one the installed certificate was issued for.</summary>
    public bool ProfileChanged { get; init; }
}

/// <summary>Why a decision was made.</summary>
public enum RenewalReason
{
    /// <summary>Nothing is due.</summary>
    NotDue,

    /// <summary>No certificate has been pushed yet.</summary>
    NoCertificate,

    /// <summary>The renewal point in the certificate lifetime was reached.</summary>
    RenewalWindowReached,

    /// <summary>The certificate has expired.</summary>
    Expired,

    /// <summary>The desired profile changed.</summary>
    ProfileChanged,

    /// <summary>Only the trust list needs a fresh CRL.</summary>
    CrlExpiring,
}

/// <summary>Result of <see cref="RenewalPolicy.Evaluate"/>.</summary>
/// <param name="CertificateRenewalDue">True when a new certificate should be pushed.</param>
/// <param name="TrustListUpdateDue">True when the trust list should be pushed, at least for fresh CRLs.</param>
/// <param name="Reason">Main reason for the decision.</param>
/// <param name="NextEvaluation">When the consumer should evaluate again if nothing is done now.</param>
public sealed record RenewalDecision(
    bool CertificateRenewalDue,
    bool TrustListUpdateDue,
    RenewalReason Reason,
    DateTimeOffset NextEvaluation);

/// <summary>
/// Decides whether a renewal is due. Pure: it keeps no state and schedules nothing; the consumer
/// decides when to ask.
/// </summary>
public sealed class RenewalPolicy
{
    private readonly RenewalPolicyOptions _options;

    /// <summary>Creates a policy.</summary>
    public RenewalPolicy(RenewalPolicyOptions? options = null)
    {
        _options = options ?? new RenewalPolicyOptions();
        if (_options.RenewAfterFraction is <= 0 or >= 1)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "RenewAfterFraction must be between 0 and 1.");
        }
    }

    /// <summary>Evaluates the state at the given time.</summary>
    public RenewalDecision Evaluate(RenewalState state, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(state);

        if (state.CertificateNotBefore is not { } notBefore || state.CertificateNotAfter is not { } notAfter)
        {
            return new(true, true, RenewalReason.NoCertificate, now);
        }

        if (state.ProfileChanged)
        {
            return new(true, true, RenewalReason.ProfileChanged, now);
        }

        if (now >= notAfter)
        {
            return new(true, true, RenewalReason.Expired, now);
        }

        var renewAt = notBefore + ((notAfter - notBefore) * _options.RenewAfterFraction);
        if (now >= renewAt)
        {
            return new(true, true, RenewalReason.RenewalWindowReached, now);
        }

        var refreshCrlAt = state.CrlNextUpdate is { } crlNextUpdate
            ? CertificateRevocationList.RefreshAt(state.CrlThisUpdate, crlNextUpdate, _options.CrlRefreshMargin)
            : (DateTimeOffset?)null;
        if (refreshCrlAt is { } crlDue && now >= crlDue)
        {
            return new(false, true, RenewalReason.CrlExpiring, now);
        }

        var next = refreshCrlAt is { } crl && crl < renewAt ? crl : renewAt;
        return new(false, false, RenewalReason.NotDue, next);
    }
}
