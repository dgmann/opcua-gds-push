using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace OpcUaGdsPush.Core.IntegrationTests;

public sealed class CertificateRenewalTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task FirstIssuanceInstallsTrustListAndCertificate()
    {
        await using var env = await PushTestEnvironment.StartAsync(Ct);
        var renewal = new CertificateRenewal(env.Sessions, env.Ca);

        using var result = await renewal.RenewAsync(env.Target(), env.Profile, env.TrustList(), Ct);

        Assert.True(result.TrustList.Updated);
        Assert.Equal(env.Ca.Certificate.SubjectName.Name, result.Certificate.IssuerName.Name);

        // Without the bootstrap pin, the server is now trusted through the CA alone.
        await using var session = await env.Sessions.OpenAsync(env.Target(pinBootstrapCertificate: false), Ct);
        Assert.True(session.ServerCertificate.Span.SequenceEqual(result.Certificate.RawData));
        Assert.True((await session.ReadTrustListAsync(Ct)).ContentEquals(env.TrustList()));
    }

    [Fact]
    public async Task SecondRenewalSkipsTheUnchangedTrustList()
    {
        await using var env = await PushTestEnvironment.StartAsync(Ct);
        var renewal = new CertificateRenewal(env.Sessions, env.Ca);

        using var first = await renewal.RenewAsync(env.Target(), env.Profile, env.TrustList(), Ct);
        using var second = await renewal.RenewAsync(env.Target(), env.Profile, env.TrustList(), Ct);

        Assert.False(second.TrustList.Updated);
        Assert.NotEqual(first.Certificate.Thumbprint, second.Certificate.Thumbprint);
        Assert.NotEqual(first.Certificate.GetPublicKeyString(), second.Certificate.GetPublicKeyString());
        Assert.Equal(second.Certificate.RawData, await env.CurrentServerCertificateAsync(Ct));
    }

    [Fact]
    public async Task NewCrlOnlyUpdatesTheTrustList()
    {
        await using var env = await PushTestEnvironment.StartAsync(Ct);
        var renewal = new CertificateRenewal(env.Sessions, env.Ca);
        using var issued = await renewal.RenewAsync(env.Target(), env.Profile, env.TrustList(), Ct);

        var freshCrl = env.Ca.CreateCrl();
        var result = await renewal.UpdateTrustListAsync(env.Target(), env.TrustList(freshCrl), Ct);

        Assert.True(result.Updated);
        Assert.Equal(freshCrl.NextUpdate, result.CrlNextUpdate);
        Assert.Equal(issued.Certificate.RawData, await env.CurrentServerCertificateAsync(Ct));
        Assert.False((await renewal.UpdateTrustListAsync(env.Target(), env.TrustList(freshCrl), Ct)).Updated);
    }

    [Fact]
    public async Task InvalidCertificateIsNotPushedAndTheTransactionIsCancelled()
    {
        await using var env = await PushTestEnvironment.StartAsync(Ct);
        var before = await env.CurrentServerCertificateAsync(Ct);
        var renewal = new CertificateRenewal(env.Sessions, new ServerAuthOnlySigner(env.Ca.Certificate));

        var exception = await Assert.ThrowsAsync<GdsPushException>(
            () => renewal.RenewAsync(env.Target(), env.Profile, env.TrustList(), Ct));

        Assert.Equal(GdsPushErrorKind.ValidationFailed, exception.Kind);
        Assert.Contains(exception.ValidationFailures, f => f.Rule == CertificateValidationRule.ExtendedKeyUsage);
        Assert.Equal(before, await env.CurrentServerCertificateAsync(Ct));

        // No transaction is left behind: a compliant renewal succeeds right away.
        using var result = await new CertificateRenewal(env.Sessions, env.Ca).RenewAsync(env.Target(), env.Profile, env.TrustList(), Ct);
    }

    [Fact]
    public async Task SignerFailureIsReportedAsRejection()
    {
        await using var env = await PushTestEnvironment.StartAsync(Ct);
        var renewal = new CertificateRenewal(env.Sessions, new FailingSigner());

        var exception = await Assert.ThrowsAsync<GdsPushException>(
            () => renewal.RenewAsync(env.Target(), env.Profile, env.TrustList(), Ct));

        Assert.Equal(GdsPushErrorKind.SignerRejected, exception.Kind);
        using var result = await new CertificateRenewal(env.Sessions, env.Ca).RenewAsync(env.Target(), env.Profile, env.TrustList(), Ct);
    }

    [Fact]
    public async Task OpenTransactionOfAnotherSessionIsReportedAsPending()
    {
        await using var env = await PushTestEnvironment.StartAsync(Ct);
        await using var other = await env.Sessions.OpenAsync(env.Target(), Ct);
        Assert.True(await other.WriteTrustListAsync(env.TrustList(), Ct));

        var exception = await Assert.ThrowsAsync<GdsPushException>(
            () => new CertificateRenewal(env.Sessions, env.Ca).RenewAsync(env.Target(), env.Profile, env.TrustList(), Ct));

        Assert.Equal(GdsPushErrorKind.TransactionPending, exception.Kind);
        await other.CancelChangesAsync(Ct);
    }

    [Fact]
    public async Task ClosingASessionDiscardsAStagedCertificate()
    {
        await using var env = await PushTestEnvironment.StartAsync(Ct);
        await new CertificateRenewal(env.Sessions, env.Ca).UpdateTrustListAsync(env.Target(), env.TrustList(), Ct);
        var before = await env.CurrentServerCertificateAsync(Ct);

        await using (var session = await env.Sessions.OpenAsync(env.Target(), Ct))
        {
            var csr = await session.CreateSigningRequestAsync(CertificateType.RsaSha256, env.Profile.Subject, regenerateKey: true, Ct);
            using var signed = await env.Ca.SignAsync(new SigningRequest(csr, env.Profile), Ct);
            Assert.True(await session.UpdateCertificateAsync(CertificateType.RsaSha256, signed.Certificate, signed.IssuerChain, Ct));

            // The connection ends before ApplyChanges.
        }

        Assert.Equal(before, await env.CurrentServerCertificateAsync(Ct));
        using var result = await new CertificateRenewal(env.Sessions, env.Ca).RenewAsync(env.Target(), env.Profile, env.TrustList(), Ct);
    }

    [Fact]
    public async Task WrongPasswordIsAccessDenied()
    {
        await using var env = await PushTestEnvironment.StartAsync(Ct);

        var exception = await Assert.ThrowsAsync<GdsPushException>(
            async () => await env.Sessions.OpenAsync(env.Target(password: "wrong"), Ct));

        Assert.Equal(GdsPushErrorKind.AccessDenied, exception.Kind);
    }

    [Fact]
    public async Task UnpinnedSelfSignedServerIsUntrusted()
    {
        await using var env = await PushTestEnvironment.StartAsync(Ct);

        var exception = await Assert.ThrowsAsync<GdsPushException>(
            async () => await env.Sessions.OpenAsync(env.Target(pinBootstrapCertificate: false), Ct));

        Assert.Equal(GdsPushErrorKind.ServerUntrusted, exception.Kind);
    }

    [Fact]
    public async Task ServicesResolveFromDependencyInjection()
    {
        await using var env = await PushTestEnvironment.StartAsync(Ct);
        var services = new ServiceCollection()
            .AddSingleton<IClientIdentityProvider>(new StaticClientIdentityProvider(env.Identity))
            .AddSingleton<ICertificateSigner>(env.Ca)
            .AddOpcUaGdsPush(o => o.Renewal = o.Renewal with { SignerTimeout = TimeSpan.FromSeconds(30) });
        await using var provider = services.BuildServiceProvider();

        using var result = await provider.GetRequiredService<CertificateRenewal>()
            .RenewAsync(env.Target(), env.Profile, env.TrustList(), Ct);

        Assert.NotNull(provider.GetRequiredService<ICrlSource>());
        Assert.False(provider.GetRequiredService<RenewalPolicy>().Evaluate(
            new RenewalState { CertificateNotBefore = result.Certificate.NotBefore, CertificateNotAfter = result.Certificate.NotAfter },
            DateTimeOffset.UtcNow).CertificateRenewalDue);
    }

    private sealed class FailingSigner : ICertificateSigner
    {
        public ValueTask<SigningResult> SignAsync(SigningRequest request, CancellationToken cancellationToken = default) =>
            throw new InvalidOperationException("Denied by policy.");
    }

    /// <summary>Issues certificates without the clientAuth EKU, which OPC UA requires.</summary>
    private sealed class ServerAuthOnlySigner(X509Certificate2 ca) : ICertificateSigner
    {
        public ValueTask<SigningResult> SignAsync(SigningRequest request, CancellationToken cancellationToken = default)
        {
            var csr = CertificateRequest.LoadSigningRequest(
                request.Csr.Span, HashAlgorithmName.SHA256, out _,
                CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions, RSASignaturePadding.Pkcs1);
            var san = csr.CertificateExtensions.OfType<X509SubjectAlternativeNameExtension>().Single();
            csr.CertificateExtensions.Clear();
            csr.CertificateExtensions.Add(san);
            csr.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            csr.CertificateExtensions.Add(new X509KeyUsageExtension(
                X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.NonRepudiation
                | X509KeyUsageFlags.KeyEncipherment | X509KeyUsageFlags.DataEncipherment, true));
            csr.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));
            csr.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(ca, true, false));
            var now = DateTimeOffset.UtcNow;
            var certificate = csr.Create(ca, now.AddMinutes(-5), now.AddDays(30), RandomNumberGenerator.GetBytes(16));
            return ValueTask.FromResult(new SigningResult(certificate, []));
        }
    }
}
