using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging;
using Opc.Ua;
using Opc.Ua.Configuration;
using Opc.Ua.Gds.Client;
using OpcUaGdsPush.TestServer;

namespace OpcUaGdsPush.StackBehavior.Tests;

/// <summary>
/// A push test server plus a client application configuration that connects to it as SecurityAdmin.
/// </summary>
internal sealed class PushEnvironment : IAsyncDisposable
{
    private readonly string _root;
    private readonly string _adminPassword;

    private PushEnvironment(string root, string adminPassword, PushTestServer server, ApplicationConfiguration clientConfiguration)
    {
        _root = root;
        _adminPassword = adminPassword;
        Server = server;
        ClientConfiguration = clientConfiguration;
    }

    public PushTestServer Server { get; }

    public ApplicationConfiguration ClientConfiguration { get; }

    public static async Task<PushEnvironment> StartAsync(CancellationToken cancellationToken)
    {
        var root = Path.Combine(Path.GetTempPath(), "opcua-gds-push-tests", Guid.NewGuid().ToString("N"));
        var adminPassword = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));

        var server = await PushTestServer.StartAsync(
            Path.Combine(root, "server-pki"), GetFreePort(), adminPassword, cancellationToken: cancellationToken);

        var telemetry = DefaultTelemetry.Create(builder => builder.SetMinimumLevel(LogLevel.Warning));
        var application = new ApplicationInstance(telemetry)
        {
            ApplicationName = "OpcUaGdsPush Stack Behavior Tests",
            ApplicationType = ApplicationType.Client,
        };

        var clientPki = Path.Combine(root, "client-pki");
        var certificates = ApplicationConfigurationBuilder.CreateDefaultApplicationCertificates(
            "CN=OpcUaGdsPush Stack Behavior Tests, O=opcua-gds-push",
            CertificateStoreType.Directory,
            clientPki);

        var configuration = await application
            .Build("urn:localhost:opcua-gds-push:stack-behavior-tests", "urn:opcua-gds-push:stack-behavior-tests")
            .AsClient()
            .AddSecurityConfiguration(certificates, clientPki, clientPki)
            .SetAutoAcceptUntrustedCertificates(true)
            .CreateAsync(cancellationToken);

        await application.CheckApplicationInstanceCertificatesAsync(true, ct: cancellationToken);

        // The spike does not provision the client's trust for the server; see docs/adr/0001.
        configuration.CertificateManager?.AcceptError = static (_, error) =>
            error.StatusCode == StatusCodes.BadCertificateUntrusted
            || error.StatusCode == StatusCodes.BadCertificateRevocationUnknown
            || error.StatusCode == StatusCodes.BadCertificateIssuerRevocationUnknown;

        return new PushEnvironment(root, adminPassword, server, configuration);
    }

    /// <summary>Creates a push client that is connected as SecurityAdmin.</summary>
    public async Task<ServerPushConfigurationClient> ConnectAsync(CancellationToken cancellationToken)
    {
        var client = new ServerPushConfigurationClient(ClientConfiguration)
        {
            AdminCredentials = new UserIdentity(PushTestServer.AdminUserName, Encoding.UTF8.GetBytes(_adminPassword)),
        };
        await client.ConnectAsync(Server.EndpointUrl, cancellationToken);
        return client;
    }

    public async ValueTask DisposeAsync()
    {
        await Server.DisposeAsync();
        try
        {
            Directory.Delete(_root, recursive: true);
        }
        catch (IOException)
        {
            // Best effort cleanup of the temporary PKI.
        }
    }

    private static int GetFreePort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }
}
