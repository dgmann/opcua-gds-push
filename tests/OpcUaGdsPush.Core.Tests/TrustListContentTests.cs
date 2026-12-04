using OpcUaGdsPush.Testing;
using Xunit;

namespace OpcUaGdsPush.Core.Tests;

public sealed class TrustListContentTests
{
    [Fact]
    public void BuilderAddsCaWithCrlAndRemovesDuplicates()
    {
        using var ca = new LocalTestSigner();
        var crl = ca.CreateCrl();

        var content = new TrustListBuilder()
            .AddTrustedCertificateAuthority(ca.Certificate, crl)
            .AddTrustedCertificateAuthority(ca.Certificate, crl)
            .Build();

        Assert.Single(content.TrustedCertificates);
        Assert.Single(content.TrustedCrls);
        Assert.Empty(content.IssuerCertificates);
        Assert.True(content.TrustedCertificates[0].Span.SequenceEqual(ca.Certificate.RawData));
    }

    [Fact]
    public void ContentEqualityIgnoresOrder()
    {
        using var first = new LocalTestSigner();
        using var second = new LocalTestSigner();

        var a = new TrustListBuilder().AddTrustedCertificate(first.Certificate).AddTrustedCertificate(second.Certificate).Build();
        var b = new TrustListBuilder().AddTrustedCertificate(second.Certificate).AddTrustedCertificate(first.Certificate).Build();

        Assert.True(a.ContentEquals(b));
    }

    [Fact]
    public void DifferentCrlMakesTheContentDifferent()
    {
        using var ca = new LocalTestSigner();
        var a = new TrustListBuilder().AddTrustedCertificateAuthority(ca.Certificate, ca.CreateCrl()).Build();
        var b = new TrustListBuilder().AddTrustedCertificateAuthority(ca.Certificate, ca.CreateCrl()).Build();

        Assert.False(a.ContentEquals(b));
    }

    [Fact]
    public void ApproximateSizeCoversAllEntries()
    {
        using var ca = new LocalTestSigner();
        var crl = ca.CreateCrl();
        var content = new TrustListBuilder().AddTrustedCertificateAuthority(ca.Certificate, crl).Build();

        Assert.True(content.ApproximateEncodedSize > ca.Certificate.RawData.Length + crl.RawData.Length);
        Assert.True(TrustListContent.Empty.ApproximateEncodedSize < content.ApproximateEncodedSize);
    }
}
