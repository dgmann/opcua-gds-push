using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using OpcUaGdsPush.Testing;
using Xunit;

namespace OpcUaGdsPush.Core.Tests;

public sealed class IssuedCertificateValidatorTests : IDisposable
{
    private readonly LocalTestSigner _ca = new();

    public void Dispose() => _ca.Dispose();

    [Theory]
    [InlineData(CertificateType.RsaSha256)]
    [InlineData(CertificateType.NistP256)]
    [InlineData(CertificateType.NistP384)]
    public async Task CertificatesFromTheLocalTestSignerAreValid(CertificateType type)
    {
        using var ca = new LocalTestSigner(new LocalTestSignerOptions { CaKeyType = type });
        var csr = TestCertificates.CreateCsr(type);
        var profile = TestCertificates.Profile(type);

        using var result = await ca.SignAsync(new SigningRequest(csr, profile), TestContext.Current.CancellationToken);

        var validation = Validate(result.Certificate, csr, profile, ca.Certificate);
        Assert.True(validation.IsValid, string.Join(Environment.NewLine, validation.Failures));
    }

    [Fact]
    public async Task EccCertificateFromAnRsaCaFailsOnlyOnTheSignatureAlgorithm()
    {
        var csr = TestCertificates.CreateCsr(CertificateType.NistP256);
        var profile = TestCertificates.Profile(CertificateType.NistP256);

        using var result = await _ca.SignAsync(new SigningRequest(csr, profile), TestContext.Current.CancellationToken);

        AssertOnlyRule(CertificateValidationRule.SignatureAlgorithm, Validate(result.Certificate, csr, profile));
    }

    [Fact]
    public void MissingClientAuthIsRejected()
    {
        var csr = TestCertificates.CreateCsr(CertificateType.RsaSha256);
        using var certificate = TestCertificates.Issue(_ca.Certificate, csr, r =>
            TestCertificates.Replace<X509EnhancedKeyUsageExtension>(
                r, new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false)));

        AssertOnlyRule(CertificateValidationRule.ExtendedKeyUsage, Validate(certificate, csr));
    }

    [Fact]
    public void MissingNonRepudiationIsRejected()
    {
        var csr = TestCertificates.CreateCsr(CertificateType.RsaSha256);
        using var certificate = TestCertificates.Issue(_ca.Certificate, csr, r =>
            TestCertificates.Replace<X509KeyUsageExtension>(r, new X509KeyUsageExtension(
                X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment | X509KeyUsageFlags.DataEncipherment, true)));

        AssertOnlyRule(CertificateValidationRule.KeyUsage, Validate(certificate, csr));
    }

    [Fact]
    public void WrongApplicationUriIsRejected()
    {
        var csr = TestCertificates.CreateCsr(CertificateType.RsaSha256, "urn:some-other-server");
        using var certificate = TestCertificates.Issue(_ca.Certificate, csr);

        AssertOnlyRule(CertificateValidationRule.ApplicationUri, Validate(certificate, csr));
    }

    [Fact]
    public void CertificateForAnotherKeyIsRejected()
    {
        var csr = TestCertificates.CreateCsr(CertificateType.RsaSha256);
        var otherCsr = TestCertificates.CreateCsr(CertificateType.RsaSha256);
        using var certificate = TestCertificates.Issue(_ca.Certificate, otherCsr);

        AssertOnlyRule(CertificateValidationRule.PublicKeyMismatch, Validate(certificate, csr));
    }

    [Fact]
    public void CertificateFromAnUntrustedCaIsRejected()
    {
        using var otherCa = new LocalTestSigner();
        var csr = TestCertificates.CreateCsr(CertificateType.RsaSha256);
        using var certificate = TestCertificates.Issue(otherCa.Certificate, csr);

        AssertOnlyRule(CertificateValidationRule.Chain, Validate(certificate, csr, trustAnchor: _ca.Certificate));
    }

    [Fact]
    public void CertificateLivingLongerThanRequestedIsRejected()
    {
        var csr = TestCertificates.CreateCsr(CertificateType.RsaSha256);
        using var certificate = TestCertificates.Issue(_ca.Certificate, csr, lifetime: TimeSpan.FromDays(365));

        AssertOnlyRule(CertificateValidationRule.Lifetime, Validate(certificate, csr));
    }

    [Fact]
    public void ExpiredCertificateIsRejected()
    {
        var csr = TestCertificates.CreateCsr(CertificateType.RsaSha256);
        using var certificate = TestCertificates.Issue(_ca.Certificate, csr);

        var result = Validate(certificate, csr, now: DateTimeOffset.UtcNow.AddDays(31));
        Assert.Contains(result.Failures, f => f.Rule == CertificateValidationRule.Validity);
    }

    [Fact]
    public void CaCertificateIsRejected()
    {
        var csr = TestCertificates.CreateCsr(CertificateType.RsaSha256);
        using var certificate = TestCertificates.Issue(_ca.Certificate, csr, r =>
            TestCertificates.Replace<X509BasicConstraintsExtension>(r, new X509BasicConstraintsExtension(true, false, 0, true)));

        Assert.Contains(Validate(certificate, csr).Failures, f => f.Rule == CertificateValidationRule.CertificateAuthority);
    }

    [Fact]
    public void RsaKeyForAnEccProfileIsRejected()
    {
        var csr = TestCertificates.CreateCsr(CertificateType.RsaSha256);
        using var certificate = TestCertificates.Issue(_ca.Certificate, csr);

        var result = Validate(certificate, csr, TestCertificates.Profile(CertificateType.NistP256));
        Assert.Contains(result.Failures, f => f.Rule == CertificateValidationRule.KeyType);
        Assert.Contains(result.Failures, f => f.Rule == CertificateValidationRule.SignatureAlgorithm);
    }

    [Fact]
    public void MissingDnsNameIsRejected()
    {
        var csr = TestCertificates.CreateCsr(CertificateType.RsaSha256);
        using var certificate = TestCertificates.Issue(_ca.Certificate, csr);
        var profile = TestCertificates.Profile() with { DnsNames = ["press4.example.test", "press4-backup.example.test"] };

        AssertOnlyRule(CertificateValidationRule.DnsName, Validate(certificate, csr, profile));
    }

    private CertificateValidationResult Validate(
        X509Certificate2 certificate,
        byte[] csr,
        CertificateProfile? profile = null,
        X509Certificate2? trustAnchor = null,
        DateTimeOffset? now = null) =>
        IssuedCertificateValidator.Validate(new IssuedCertificateCheck
        {
            Certificate = certificate,
            Csr = csr,
            Profile = profile ?? TestCertificates.Profile(),
            TrustAnchors = [trustAnchor ?? _ca.Certificate],
            Now = now ?? DateTimeOffset.UtcNow,
        });

    private static void AssertOnlyRule(CertificateValidationRule rule, CertificateValidationResult result) =>
        Assert.Equal([rule], result.Failures.Select(f => f.Rule));
}
