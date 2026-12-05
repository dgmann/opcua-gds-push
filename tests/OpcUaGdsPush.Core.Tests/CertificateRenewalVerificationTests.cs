using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using OpcUaGdsPush.Testing;
using Xunit;

namespace OpcUaGdsPush.Core.Tests;

/// <summary>How the renewal checks, after ApplyChanges, that the server uses the new certificate.</summary>
public sealed class CertificateRenewalVerificationTests : IDisposable
{
    private static readonly Uri Endpoint = new("opc.tcp://device.example.test:4840");

    private readonly LocalTestSigner _ca = new();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task AcceptsTheNewCertificateReportedWithAnotherType()
    {
        // node-opcua reports any RSA certificate as RsaMinApplicationCertificateType (i=12559).
        var server = new FakeServer { TrustList = TrustList(), ReportedTypeId = "i=12559" };

        using var result = await Renewal(server).RenewAsync(Target(), Profile(), TrustList(), Ct);

        Assert.Equal(result.Certificate.RawData, server.Installed);
    }

    [Fact]
    public async Task FailsWhenTheServerKeepsItsCertificate()
    {
        var server = new FakeServer { TrustList = TrustList(), IgnoreUpdate = true };

        var ex = await Assert.ThrowsAsync<GdsPushException>(() => Renewal(server).RenewAsync(Target(), Profile(), TrustList(), Ct));

        Assert.Equal(GdsPushErrorKind.ApplyFailed, ex.Kind);
    }

    [Fact]
    public async Task RejectsASubjectThatCannotBeRequested()
    {
        var server = new FakeServer { TrustList = TrustList() };

        var ex = await Assert.ThrowsAsync<ArgumentException>(
            () => Renewal(server).RenewAsync(Target(), Profile() with { Subject = "CN=Device, E=admin@example.test" }, TrustList(), Ct));

        Assert.Equal("profile", ex.ParamName);
        Assert.Equal(0, server.Sessions);
    }

    public void Dispose() => _ca.Dispose();

    private CertificateRenewal Renewal(FakeServer server) => new(server, _ca);

    private PushTarget Target() => new()
    {
        EndpointUrl = Endpoint,
        Credentials = new PushCredentials("admin", "secret"),
        ServerTrust = ServerTrust.Create([_ca.Certificate], [_ca.CreateCrl()], []),
    };

    private TrustListContent TrustList() => new TrustListBuilder().AddTrustedCertificateAuthority(_ca.Certificate, _ca.CreateCrl()).Build();

    private static CertificateProfile Profile() => new()
    {
        CertificateType = CertificateType.RsaSha256,
        ApplicationUri = "urn:device.example.test:device",
        Subject = "CN=Device, O=Example",
        DnsNames = ["device.example.test"],
        Lifetime = TimeSpan.FromDays(30),
    };

    private sealed class FakeServer : IPushSessionFactory
    {
        private RSA? _pendingKey;
        private byte[]? _staged;

        public required TrustListContent TrustList { get; init; }

        public string ReportedTypeId { get; init; } = "i=12560";

        public bool IgnoreUpdate { get; init; }

        public byte[] Installed { get; private set; } = [];

        public int Sessions { get; private set; }

        public ValueTask<IPushSession> OpenAsync(PushTarget target, CancellationToken cancellationToken = default)
        {
            Sessions++;
            return ValueTask.FromResult<IPushSession>(new Session(this));
        }

        private sealed class Session(FakeServer server) : IPushSession
        {
            public ReadOnlyMemory<byte> ServerCertificate => server.Installed;

            public ValueTask<IReadOnlyList<InstalledCertificate>> GetCertificatesAsync(CancellationToken cancellationToken = default) =>
                ValueTask.FromResult<IReadOnlyList<InstalledCertificate>>(
                    [new InstalledCertificate(server.ReportedTypeId == "i=12560" ? CertificateType.RsaSha256 : null, server.ReportedTypeId, server.Installed)]);

            // The fake already has the desired trust list, so that only the certificate is pushed.
            public ValueTask<TrustListContent> ReadTrustListAsync(CancellationToken cancellationToken = default) =>
                ValueTask.FromResult(server.TrustList);

            public ValueTask<bool> WriteTrustListAsync(TrustListContent trustList, CancellationToken cancellationToken = default) =>
                ValueTask.FromResult(false);

            public ValueTask<byte[]> CreateSigningRequestAsync(
                CertificateType certificateType, string subject, bool regenerateKey, CancellationToken cancellationToken = default)
            {
                server._pendingKey = RSA.Create(2048);
                var request = new CertificateRequest(subject, server._pendingKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                var san = new SubjectAlternativeNameBuilder();
                san.AddUri(new Uri("urn:device.example.test:device"));
                san.AddDnsName("device.example.test");
                request.CertificateExtensions.Add(san.Build());
                return ValueTask.FromResult(request.CreateSigningRequest());
            }

            public ValueTask<bool> UpdateCertificateAsync(
                CertificateType certificateType,
                X509Certificate2 certificate,
                IReadOnlyList<X509Certificate2> issuerChain,
                CancellationToken cancellationToken = default)
            {
                server._staged = certificate.RawData;
                return ValueTask.FromResult(true);
            }

            public ValueTask ApplyChangesAsync(CancellationToken cancellationToken = default)
            {
                if (!server.IgnoreUpdate && server._staged is { } staged)
                {
                    server.Installed = staged;
                }

                return ValueTask.CompletedTask;
            }

            public ValueTask CancelChangesAsync(CancellationToken cancellationToken = default) => ValueTask.CompletedTask;

            public ValueTask DisposeAsync() => ValueTask.CompletedTask;
        }
    }
}
