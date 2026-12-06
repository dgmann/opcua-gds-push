using Xunit;

namespace OpcUaGdsPush.Core.Tests;

public sealed class RenewalPolicyTests
{
    private static readonly DateTimeOffset NotBefore = new(2026, 12, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset NotAfter = NotBefore.AddDays(30);
    private static readonly DateTimeOffset RenewAt = NotBefore.AddDays(20);

    private readonly RenewalPolicy _policy = new();

    [Fact]
    public void WithoutCertificateEverythingIsDue()
    {
        var decision = _policy.Evaluate(new RenewalState(), NotBefore);

        Assert.Equal(new RenewalDecision(true, true, RenewalReason.NoCertificate, NotBefore), decision);
    }

    [Fact]
    public void BeforeTheRenewalPointNothingIsDueAndTheNextEvaluationIsTheRenewalPoint()
    {
        var decision = _policy.Evaluate(Installed(), NotBefore.AddDays(5));

        Assert.Equal(new RenewalDecision(false, false, RenewalReason.NotDue, RenewAt), decision);
    }

    [Fact]
    public void AtTwoThirdsOfTheLifetimeTheCertificateIsRenewed()
    {
        var decision = _policy.Evaluate(Installed(), RenewAt);

        Assert.True(decision.CertificateRenewalDue);
        Assert.Equal(RenewalReason.RenewalWindowReached, decision.Reason);
    }

    [Fact]
    public void ExpiredCertificateIsRenewed()
    {
        var decision = _policy.Evaluate(Installed(), NotAfter.AddSeconds(1));

        Assert.Equal(RenewalReason.Expired, decision.Reason);
        Assert.True(decision.CertificateRenewalDue);
    }

    [Fact]
    public void ChangedProfileIsRenewedImmediately()
    {
        var decision = _policy.Evaluate(Installed() with { ProfileChanged = true }, NotBefore.AddDays(1));

        Assert.Equal(RenewalReason.ProfileChanged, decision.Reason);
    }

    [Fact]
    public void ExpiringCrlOnlyRequiresATrustListUpdate()
    {
        var crlNextUpdate = NotBefore.AddDays(7);
        var decision = _policy.Evaluate(Installed() with { CrlNextUpdate = crlNextUpdate }, crlNextUpdate.AddHours(-12));

        Assert.False(decision.CertificateRenewalDue);
        Assert.True(decision.TrustListUpdateDue);
        Assert.Equal(RenewalReason.CrlExpiring, decision.Reason);
    }

    [Fact]
    public void NextEvaluationIsTheEarlierOfCrlRefreshAndRenewal()
    {
        var crlNextUpdate = NotBefore.AddDays(7);
        var decision = _policy.Evaluate(Installed() with { CrlNextUpdate = crlNextUpdate }, NotBefore.AddDays(1));

        Assert.Equal(crlNextUpdate.AddDays(-1), decision.NextEvaluation);
    }

    [Fact]
    public void ShortLivedCrlIsRefreshedAfterFourFifthsOfItsValidity()
    {
        // An 8 hour CRL with the default one day margin would be due from the moment it is issued.
        var crlThisUpdate = NotBefore.AddDays(1);
        var crlNextUpdate = crlThisUpdate.AddHours(8);
        var state = Installed() with { CrlThisUpdate = crlThisUpdate, CrlNextUpdate = crlNextUpdate };

        var fresh = _policy.Evaluate(state, crlThisUpdate.AddMinutes(5));
        var late = _policy.Evaluate(state, crlThisUpdate.AddHours(6.5));

        Assert.Equal(new RenewalDecision(false, false, RenewalReason.NotDue, crlThisUpdate.AddHours(6.4)), fresh);
        Assert.Equal(RenewalReason.CrlExpiring, late.Reason);
    }

    [Fact]
    public void LongLivedCrlKeepsTheFullMargin()
    {
        var crlThisUpdate = NotBefore;
        var crlNextUpdate = NotBefore.AddDays(7);

        var decision = _policy.Evaluate(Installed() with { CrlThisUpdate = crlThisUpdate, CrlNextUpdate = crlNextUpdate }, NotBefore.AddDays(1));

        Assert.Equal(crlNextUpdate.AddDays(-1), decision.NextEvaluation);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    public void RenewalFractionMustBeBetweenZeroAndOne(double fraction) =>
        Assert.Throws<ArgumentOutOfRangeException>(() => new RenewalPolicy(new RenewalPolicyOptions { RenewAfterFraction = fraction }));

    private static RenewalState Installed() => new() { CertificateNotBefore = NotBefore, CertificateNotAfter = NotAfter };
}
