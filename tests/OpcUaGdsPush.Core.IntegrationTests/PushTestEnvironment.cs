using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using OpcUaGdsPush.Testing;
using OpcUaGdsPush.TestServer;

namespace OpcUaGdsPush.Core.IntegrationTests;

/// <summary>
/// A test server with its self-signed bootstrap certificate, a local CA and a client identity issued by that CA.
/// </summary>
internal sealed class PushTestEnvironment : IAsyncDisposable
{
    private const string ClientApplicationUri = "urn:localhost:opcua-gds-push:integration-tests";

    private readonly string _root;
    private readonly string _adminPassword;
    private readonly CertificateRevocationList _crl;

    private PushTestEnvironment(string root, string adminPassword, PushTestServer server, LocalTestSigner ca, ClientIdentity identity)
    {
        _root = root;
        _adminPassword = adminPassword;
        Server = server;
        Ca = ca;
        Identity = identity;
        _crl = ca.CreateCrl();
        BootstrapFingerprints = ReadBootstrapFingerprints(server.PkiRoot);
        Sessions = new PushSessionFactory(
            new StaticClientIdentityProvider(identity),
            new PushSessionOptions { WorkingDirectory = Path.Combine(root, "client") });
    }

    public PushTestServer Server { get; }

    public LocalTestSigner Ca { get; }

    public ClientIdentity Identity { get; }

    public IReadOnlyList<string> BootstrapFingerprints { get; }

    public PushSessionFactory Sessions { get; }

    public CertificateProfile Profile { get; } = new()
    {
        CertificateType = CertificateType.RsaSha256,
        ApplicationUri = PushTestServer.ApplicationUri,
        Subject = PushTestServer.SubjectName,
        Lifetime = TimeSpan.FromDays(30),
    };

    public static async Task<PushTestEnvironment> StartAsync(CancellationToken cancellationToken)
    {
        var root = Path.Combine(Path.GetTempPath(), "opcua-gds-push-integration", Guid.NewGuid().ToString("N"));
        var adminPassword = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        var ca = new LocalTestSigner();
        var server = await PushTestServer.StartAsync(
            Path.Combine(root, "server-pki"),
            GetFreePort(),
            adminPassword,
            trustedCertificates: [ca.Certificate.RawData],
            trustedCrls: [ca.CreateCrl().RawData.ToArray()],
            cancellationToken: cancellationToken);
        var identity = await IssueClientIdentityAsync(ca, cancellationToken);
        return new PushTestEnvironment(root, adminPassword, server, ca, identity);
    }

    /// <summary>Target that trusts the CA and, unless disabled, the bootstrap certificate of the server.</summary>
    public PushTarget Target(bool pinBootstrapCertificate = true, string? password = null) => new()
    {
        EndpointUrl = new Uri(Server.EndpointUrl),
        Credentials = new PushCredentials(PushTestServer.AdminUserName, password ?? _adminPassword),
        ServerTrust = ServerTrust.Create(
            [Ca.Certificate], [_crl], pinBootstrapCertificate ? BootstrapFingerprints : []),
    };

    /// <summary>The desired trust list: the CA with its CRL.</summary>
    public TrustListContent TrustList(CertificateRevocationList? crl = null) =>
        new TrustListBuilder().AddTrustedCertificateAuthority(Ca.Certificate, crl ?? _crl).Build();

    /// <summary>Returns the certificate the server currently presents.</summary>
    public async Task<byte[]> CurrentServerCertificateAsync(CancellationToken cancellationToken)
    {
        await using var session = await Sessions.OpenAsync(Target(), cancellationToken);
        return session.ServerCertificate.ToArray();
    }

    public async ValueTask DisposeAsync()
    {
        await Server.DisposeAsync();
        Ca.Dispose();
        Identity.Certificate.Dispose();
        try
        {
            Directory.Delete(_root, recursive: true);
        }
        catch (IOException)
        {
            // Best effort cleanup.
        }
    }

    private static async Task<ClientIdentity> IssueClientIdentityAsync(LocalTestSigner ca, CancellationToken cancellationToken)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=OpcUaGdsPush Integration Tests, O=opcua-gds-push", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddUri(new Uri(ClientApplicationUri));
        san.AddDnsName("localhost");
        request.CertificateExtensions.Add(san.Build());

        using var signed = await ca.SignAsync(
            new SigningRequest(request.CreateSigningRequest(), new CertificateProfile
            {
                CertificateType = CertificateType.RsaSha256,
                ApplicationUri = ClientApplicationUri,
                Subject = request.SubjectName.Name,
                Lifetime = TimeSpan.FromDays(30),
            }),
            cancellationToken);
        return new ClientIdentity(signed.Certificate.CopyWithPrivateKey(key), "OpcUaGdsPush Integration Tests");
    }

    /// <summary>Fingerprints of the self-signed certificates the server created on first start, one per certificate type.</summary>
    private static List<string> ReadBootstrapFingerprints(string pkiRoot) =>
        Directory.GetFiles(Path.Combine(pkiRoot, "certs"), "*.der")
            .Select(f => ServerTrust.Fingerprint(File.ReadAllBytes(f)))
            .ToList();

    private static int GetFreePort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }
}
