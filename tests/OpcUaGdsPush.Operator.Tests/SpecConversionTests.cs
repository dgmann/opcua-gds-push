using OpcUaGdsPush.Operator.Entities;
using OpcUaGdsPush.Operator.Reconciliation;
using Xunit;

namespace OpcUaGdsPush.Operator.Tests;

public sealed class SpecConversionTests
{
    [Theory]
    [InlineData("720h", 720 * 60)]
    [InlineData("1h30m", 90)]
    [InlineData("90m", 90)]
    [InlineData("2h0m30s", 120.5)]
    public void ParsesGoDurations(string value, double minutes) =>
        Assert.Equal(TimeSpan.FromMinutes(minutes), SpecConversion.ParseDuration(value));

    [Theory]
    [InlineData("")]
    [InlineData("30d")]
    [InlineData("1.5h")]
    [InlineData("m30")]
    public void RejectsOtherDurations(string value) =>
        Assert.Throws<InvalidConfigurationException>(() => SpecConversion.ParseDuration(value));

    [Fact]
    public void RenewBeforeBecomesAFractionOfTheDuration()
    {
        var spec = Spec();
        spec.Certificate.Duration = "100h";
        spec.Certificate.RenewBefore = "25h";

        Assert.Equal(0.75, SpecConversion.RenewAfterFraction(spec), 6);

        spec.Certificate.RenewBefore = null;
        Assert.Equal(2.0 / 3.0, SpecConversion.RenewAfterFraction(spec), 6);

        spec.Certificate.RenewBefore = "100h";
        Assert.Throws<InvalidConfigurationException>(() => SpecConversion.RenewAfterFraction(spec));
    }

    [Fact]
    public void ProfileContainsTheSpecValues()
    {
        var spec = Spec();
        spec.Certificate.Type = "NistP256";
        spec.Certificate.DnsNames = ["press4.example.test"];
        spec.Certificate.IpAddresses = ["192.0.2.10"];

        var profile = SpecConversion.ToProfile(spec);

        Assert.Equal(CertificateType.NistP256, profile.CertificateType);
        Assert.Equal(spec.ApplicationUri, profile.ApplicationUri);
        Assert.Equal(spec.Certificate.Subject, profile.Subject);
        Assert.Equal(["press4.example.test"], profile.DnsNames);
        Assert.Equal("192.0.2.10", Assert.Single(profile.IpAddresses).ToString());
        Assert.Equal(SpecConversion.DefaultDuration, profile.Lifetime);
    }

    [Theory]
    [InlineData("Ed25519", null)]
    [InlineData("RsaSha256", "not-an-ip")]
    public void InvalidProfileValuesAreConfigurationErrors(string type, string? ip)
    {
        var spec = Spec();
        spec.Certificate.Type = type;
        if (ip is not null)
        {
            spec.Certificate.IpAddresses = [ip];
        }

        Assert.Throws<InvalidConfigurationException>(() => SpecConversion.ToProfile(spec));
    }

    [Fact]
    public void ProfileHashIgnoresOrderButNotContent()
    {
        var a = Spec();
        a.Certificate.DnsNames = ["a.example.test", "b.example.test"];
        var b = Spec();
        b.Certificate.DnsNames = ["b.example.test", "a.example.test"];
        var c = Spec();
        c.Certificate.DnsNames = ["a.example.test"];
        var d = Spec();
        d.IssuerRef.Name = "other";

        Assert.Equal(SpecConversion.ProfileHash(a), SpecConversion.ProfileHash(b));
        Assert.NotEqual(SpecConversion.ProfileHash(a), SpecConversion.ProfileHash(c));
        Assert.NotEqual(SpecConversion.ProfileHash(c), SpecConversion.ProfileHash(d));
    }

    [Fact]
    public void ParsesPemBundles()
    {
        using var first = new OpcUaGdsPush.Testing.LocalTestSigner();
        using var second = new OpcUaGdsPush.Testing.LocalTestSigner();
        var pem = System.Text.Encoding.ASCII.GetBytes(first.Certificate.ExportCertificatePem() + "\n" + second.Certificate.ExportCertificatePem());

        var certificates = SpecConversion.ParsePemCertificates(pem, "bundle");

        Assert.Equal(2, certificates.Count);
        Assert.Throws<InvalidConfigurationException>(() => SpecConversion.ParsePemCertificates("no pem"u8.ToArray(), "bundle"));
    }

    internal static OpcUaServerSpec Spec() => new()
    {
        EndpointUrl = "opc.tcp://press4.example.test:4840",
        ApplicationUri = "urn:press4",
        Certificate = new CertificateSpec { Subject = "CN=Press 4" },
        IssuerRef = new IssuerRefSpec { Name = "opcua-ca" },
        TrustList = new TrustListSpec { CaBundleRef = new KeyReference { Name = "opcua-ca" } },
        CredentialsSecretRef = new LocalObjectReference { Name = "press4-admin" },
    };
}
