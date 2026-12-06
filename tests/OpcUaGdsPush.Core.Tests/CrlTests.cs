using System.Net;
using OpcUaGdsPush.Internal;
using OpcUaGdsPush.Testing;
using Xunit;

namespace OpcUaGdsPush.Core.Tests;

public sealed class CrlTests
{
    private static readonly Uri CrlUri = new("http://pki.example.test/ca.crl");

    [Theory]
    [InlineData(CertificateType.RsaSha256)]
    [InlineData(CertificateType.NistP256)]
    [InlineData(CertificateType.NistP384)]
    public void ParsedCrlIsIssuedByItsCaOnly(CertificateType caKeyType)
    {
        var time = new ManualTimeProvider(new DateTimeOffset(2026, 12, 4, 12, 0, 0, TimeSpan.Zero));
        using var ca = new LocalTestSigner(new LocalTestSignerOptions { CaKeyType = caKeyType, TimeProvider = time });
        using var other = new LocalTestSigner(new LocalTestSignerOptions { CaKeyType = caKeyType, CaSubject = ca.Certificate.Subject });

        var crl = ca.CreateCrl();

        Assert.Equal(time.GetUtcNow().AddDays(7), crl.NextUpdate);
        Assert.True(crl.ThisUpdate < time.GetUtcNow());
        Assert.True(crl.IsIssuedBy(ca.Certificate));
        Assert.False(crl.IsIssuedBy(other.Certificate));
    }

    [Fact]
    public void DistributionPointIsReadFromTheCaCertificate()
    {
        using var ca = new LocalTestSigner(new LocalTestSignerOptions { CrlDistributionPoint = CrlUri, CrlDistributionPointInCaCertificate = true });

        Assert.Equal([CrlUri.AbsoluteUri], X509Asn1.GetCrlDistributionPointUris(ca.Certificate));
    }

    [Fact]
    public async Task CdpSourceLearnsTheDistributionPointFromAnIssuedCertificate()
    {
        // Like OpenBao, Vault or step-ca: the CA certificate has no distribution point, issued certificates do.
        using var ca = new LocalTestSigner(new LocalTestSignerOptions { CrlDistributionPoint = CrlUri });
        using var signed = await ca.SignAsync(new SigningRequest(TestCertificates.CreateCsr(CertificateType.RsaSha256), TestCertificates.Profile()), TestContext.Current.CancellationToken);
        var issued = signed.Certificate;
        using var http = new HttpClient(new CrlHandler(() => ca.CreateCrl().RawData.ToArray()));
        var source = new CdpCrlSource(http);
        var ct = TestContext.Current.CancellationToken;
        Assert.Empty(X509Asn1.GetCrlDistributionPointUris(ca.Certificate));

        var missing = await Assert.ThrowsAsync<GdsPushException>(async () => await source.GetCrlAsync(ca.Certificate, ct));
        Assert.Equal(GdsPushErrorKind.CrlUnavailable, missing.Kind);

        source.AddDistributionPoints(issued);
        Assert.True((await source.GetCrlAsync(ca.Certificate, ct)).IsIssuedBy(ca.Certificate));
    }

    [Fact]
    public async Task CdpSourceUsesConfiguredDistributionPointsOfTheCaOnly()
    {
        using var ca = new LocalTestSigner();
        using var other = new LocalTestSigner(new LocalTestSignerOptions { CaSubject = "CN=Other CA" });
        var handler = new CrlHandler(() => ca.CreateCrl().RawData.ToArray());
        using var http = new HttpClient(handler);
        var source = new CdpCrlSource(http);
        var ct = TestContext.Current.CancellationToken;

        source.AddDistributionPoints(other.Certificate.SubjectName, [CrlUri]);
        await Assert.ThrowsAsync<GdsPushException>(async () => await source.GetCrlAsync(ca.Certificate, ct));
        Assert.Equal(0, handler.Calls);

        source.AddDistributionPoints(ca.Certificate.SubjectName, [CrlUri, new Uri("ldap://ignored.example.test/crl")]);
        Assert.True((await source.GetCrlAsync(ca.Certificate, ct)).IsIssuedBy(ca.Certificate));
        Assert.Equal(1, handler.Calls);
    }

    [Fact]
    public async Task CdpSourceFetchesOnceAndCachesUntilTheRefreshMargin()
    {
        var time = new ManualTimeProvider(DateTimeOffset.UtcNow);
        using var ca = new LocalTestSigner(new LocalTestSignerOptions { CrlDistributionPoint = CrlUri, CrlDistributionPointInCaCertificate = true, TimeProvider = time });
        var handler = new CrlHandler(() => ca.CreateCrl().RawData.ToArray());
        using var http = new HttpClient(handler);
        var source = new CdpCrlSource(http, timeProvider: time);
        var ct = TestContext.Current.CancellationToken;

        var first = await source.GetCrlAsync(ca.Certificate, ct);
        var second = await source.GetCrlAsync(ca.Certificate, ct);
        Assert.Same(first, second);
        Assert.Equal(1, handler.Calls);

        time.Advance(TimeSpan.FromDays(6.5));
        var third = await source.GetCrlAsync(ca.Certificate, ct);
        Assert.NotSame(first, third);
        Assert.Equal(2, handler.Calls);
    }

    [Fact]
    public async Task CdpSourceCachesAShortLivedCrlForFourFifthsOfItsValidity()
    {
        var time = new ManualTimeProvider(DateTimeOffset.UtcNow);
        using var ca = new LocalTestSigner(new LocalTestSignerOptions
        {
            CrlDistributionPoint = CrlUri,
            CrlDistributionPointInCaCertificate = true,
            CrlLifetime = TimeSpan.FromHours(8),
            TimeProvider = time,
        });
        var handler = new CrlHandler(() => ca.CreateCrl().RawData.ToArray());
        using var http = new HttpClient(handler);
        var source = new CdpCrlSource(http, timeProvider: time);
        var ct = TestContext.Current.CancellationToken;

        // Valid from five minutes ago for 8 hours: refreshed 97 minutes before the next update.
        var first = await source.GetCrlAsync(ca.Certificate, ct);
        time.Advance(TimeSpan.FromHours(6));
        Assert.Same(first, await source.GetCrlAsync(ca.Certificate, ct));
        Assert.Equal(1, handler.Calls);

        time.Advance(TimeSpan.FromMinutes(30));
        Assert.NotSame(first, await source.GetCrlAsync(ca.Certificate, ct));
        Assert.Equal(2, handler.Calls);
    }

    [Fact]
    public async Task CdpSourceFallsBackToTheCachedCrlWhileItIsValid()
    {
        var time = new ManualTimeProvider(DateTimeOffset.UtcNow);
        using var ca = new LocalTestSigner(new LocalTestSignerOptions { CrlDistributionPoint = CrlUri, CrlDistributionPointInCaCertificate = true, TimeProvider = time });
        var handler = new CrlHandler(() => ca.CreateCrl().RawData.ToArray());
        using var http = new HttpClient(handler);
        var source = new CdpCrlSource(http, timeProvider: time);
        var ct = TestContext.Current.CancellationToken;

        var cached = await source.GetCrlAsync(ca.Certificate, ct);
        handler.Fail = true;
        time.Advance(TimeSpan.FromDays(6.5));

        Assert.Same(cached, await source.GetCrlAsync(ca.Certificate, ct));

        time.Advance(TimeSpan.FromDays(1));
        var exception = await Assert.ThrowsAsync<GdsPushException>(async () => await source.GetCrlAsync(ca.Certificate, ct));
        Assert.Equal(GdsPushErrorKind.CrlUnavailable, exception.Kind);
    }

    [Fact]
    public async Task CdpSourceRejectsACrlOfAnotherCa()
    {
        using var ca = new LocalTestSigner(new LocalTestSignerOptions { CrlDistributionPoint = CrlUri, CrlDistributionPointInCaCertificate = true });
        using var impostor = new LocalTestSigner(new LocalTestSignerOptions { CaSubject = ca.Certificate.Subject });
        using var http = new HttpClient(new CrlHandler(() => impostor.CreateCrl().RawData.ToArray()));
        var source = new CdpCrlSource(http);

        var exception = await Assert.ThrowsAsync<GdsPushException>(
            async () => await source.GetCrlAsync(ca.Certificate, TestContext.Current.CancellationToken));
        Assert.Equal(GdsPushErrorKind.CrlUnavailable, exception.Kind);
    }

    [Fact]
    public async Task CdpSourceRequiresADistributionPoint()
    {
        using var ca = new LocalTestSigner();
        using var http = new HttpClient(new CrlHandler(() => []));
        var source = new CdpCrlSource(http);

        var exception = await Assert.ThrowsAsync<GdsPushException>(
            async () => await source.GetCrlAsync(ca.Certificate, TestContext.Current.CancellationToken));
        Assert.Equal(GdsPushErrorKind.CrlUnavailable, exception.Kind);
    }

    private sealed class CrlHandler(Func<byte[]> crl) : HttpMessageHandler
    {
        public int Calls { get; private set; }

        public bool Fail { get; set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Calls++;
            Assert.Equal(CrlUri, request.RequestUri);
            return Task.FromResult(Fail
                ? new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)
                : new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(crl()) });
        }
    }
}

internal sealed class ManualTimeProvider(DateTimeOffset start) : TimeProvider
{
    private DateTimeOffset _now = start;

    public override DateTimeOffset GetUtcNow() => _now;

    public void Advance(TimeSpan by) => _now += by;
}
