using Opc.Ua;
using OpcUaGdsPush.Internal;
using Xunit;

namespace OpcUaGdsPush.Core.Tests;

public sealed class PushTargetTests
{
    [Fact]
    public void FingerprintsAreNormalized()
    {
        var trust = ServerTrust.Create(pinnedFingerprints: [string.Join(':', Enumerable.Repeat("ab", 32))]);

        Assert.Equal([string.Concat(Enumerable.Repeat("AB", 32))], trust.PinnedFingerprints);
    }

    [Fact]
    public void InvalidFingerprintIsRejected() =>
        Assert.Throws<ArgumentException>(() => ServerTrust.Create(pinnedFingerprints: ["not-a-fingerprint"]));

    [Fact]
    public void TrustWithoutCaOrPinIsRejected() =>
        Assert.Throws<ArgumentException>(() => ServerTrust.Create());

    [Fact]
    public void CredentialsDoNotRevealThePassword() =>
        Assert.DoesNotContain("secret", new PushCredentials("admin", "secret").ToString(), StringComparison.Ordinal);

    public static TheoryData<string, GdsPushErrorKind> StatusMappings => new()
    {
        { nameof(StatusCodes.BadTransactionPending), GdsPushErrorKind.TransactionPending },
        { nameof(StatusCodes.BadUserAccessDenied), GdsPushErrorKind.AccessDenied },
        { nameof(StatusCodes.BadIdentityTokenRejected), GdsPushErrorKind.AccessDenied },
        { nameof(StatusCodes.BadCertificateUntrusted), GdsPushErrorKind.ServerUntrusted },
        { nameof(StatusCodes.BadSecurityChecksFailed), GdsPushErrorKind.ServerUntrusted },
        { nameof(StatusCodes.BadNotConnected), GdsPushErrorKind.Unreachable },
        { nameof(StatusCodes.BadEncodingLimitsExceeded), GdsPushErrorKind.TrustListTooLarge },
        { nameof(StatusCodes.BadInvalidArgument), GdsPushErrorKind.UnexpectedServerResponse },
    };

    [Theory]
    [MemberData(nameof(StatusMappings))]
    public void StackStatusCodesMapToErrorKinds(string statusCode, GdsPushErrorKind expected)
    {
        var code = (StatusCode)typeof(StatusCodes).GetField(statusCode)!.GetValue(null)!;
        var translated = StackErrors.Translate(new ServiceResultException(code), "test", GdsPushErrorKind.UnexpectedServerResponse);

        Assert.Equal(expected, translated?.Kind);
    }

    [Fact]
    public void RejectedCertificateDuringUpdateIsAnApplyFailure()
    {
        var translated = StackErrors.Translate(
            new ServiceResultException(StatusCodes.BadCertificateChainIncomplete), "update", GdsPushErrorKind.ApplyFailed);

        Assert.Equal(GdsPushErrorKind.ApplyFailed, translated?.Kind);
    }

    [Fact]
    public void CancellationIsNotTranslated() =>
        Assert.Null(StackErrors.Translate(new OperationCanceledException(), "test", GdsPushErrorKind.UnexpectedServerResponse));
}
