using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Opc.Ua;
using Opc.Ua.Server;
using Opc.Ua.Server.UserDatabase;

namespace OpcUaGdsPush.TestServer;

/// <summary>
/// Hosts a minimal OPC UA server whose ServerConfiguration object accepts push management
/// calls from a user that holds the SecurityAdmin role.
/// </summary>
public sealed class PushTestServer : IAsyncDisposable
{
    /// <summary>User name of the SecurityAdmin user.</summary>
    public const string AdminUserName = "admin";

    /// <summary>Application URI of the test server.</summary>
    public const string ApplicationUri = "urn:localhost:opcua-gds-push:test-server";

    /// <summary>Subject of the test server's initial self-signed certificate.</summary>
    public const string SubjectName = "CN=OpcUaGdsPush Test Server, O=opcua-gds-push, DC=localhost";

    private readonly IHost _host;

    private PushTestServer(IHost host, string endpointUrl, string pkiRoot)
    {
        _host = host;
        EndpointUrl = endpointUrl;
        PkiRoot = pkiRoot;
    }

    /// <summary>Endpoint URL the server listens on.</summary>
    public string EndpointUrl { get; }

    /// <summary>Root directory of the server's PKI.</summary>
    public string PkiRoot { get; }

    /// <summary>
    /// Starts the server on the given port with its PKI below <paramref name="pkiRoot"/>.
    /// </summary>
    public static async Task<PushTestServer> StartAsync(
        string pkiRoot,
        int port,
        string adminPassword,
        ILoggerProvider? loggerProvider = null,
        IEnumerable<byte[]>? trustedCertificates = null,
        IEnumerable<byte[]>? trustedCrls = null,
        CancellationToken cancellationToken = default) =>
        await StartAsync(new PushTestServerOptions
        {
            PkiRoot = pkiRoot,
            Port = port,
            AdminPassword = adminPassword,
            LoggerProvider = loggerProvider,
            TrustedCertificates = trustedCertificates,
            TrustedCrls = trustedCrls,
        }, cancellationToken).ConfigureAwait(false);

    /// <summary>Starts the server with the given options.</summary>
    public static async Task<PushTestServer> StartAsync(PushTestServerOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        var (pkiRoot, port, adminPassword, loggerProvider) = (options.PkiRoot, options.Port, options.AdminPassword, options.LoggerProvider);
        var (trustedCertificates, trustedCrls) = (options.TrustedCertificates, options.TrustedCrls);
        // Bootstrap: what the device trusts before the first push, for example the operator's CA and its CRL.
        await WriteAllAsync(Path.Combine(pkiRoot, "trusted", "certs"), ".der", trustedCertificates, cancellationToken).ConfigureAwait(false);
        await WriteAllAsync(Path.Combine(pkiRoot, "trusted", "crl"), ".crl", trustedCrls, cancellationToken).ConfigureAwait(false);

        var endpointUrl = $"opc.tcp://{options.HostName}:{port}/PushTestServer";

        var users = new LinqUserDatabase();
        // Roles stored in the user database are not granted by the DI authenticators;
        // the SecurityAdmin role is granted by the identity mapping rule below.
        users.CreateUser(AdminUserName, Encoding.UTF8.GetBytes(adminPassword), [Role.AuthenticatedUser]);

        var builder = Host.CreateApplicationBuilder();
        builder.Logging.ClearProviders();
        if (loggerProvider is not null)
        {
            builder.Logging.AddProvider(loggerProvider);
        }

        // AddSecureServer only registers a user database when none exists yet.
        builder.Services.AddSingleton<IUserDatabase>(users);

        // AddSecureServer: SignAndEncrypt endpoints, UserName and X.509 user tokens,
        // user management and roles. Without IUserManagement the stack silently drops
        // the UserName authenticator.
        builder.Services
            .AddOpcUa()
            .AddSecureServer(o =>
            {
                o.ApplicationName = "OpcUaGdsPush Test Server";
                o.ApplicationUri = ApplicationUri;
                o.ProductUri = "urn:opcua-gds-push:test-server";
                o.SubjectName = SubjectName;
                o.PkiRoot = pkiRoot;
                // Test only: the server trusts the push client without provisioning its certificate.
                o.AutoAcceptUntrustedCertificates = true;
                o.EndpointUrls.Add(endpointUrl);
            })
            .ConfigureRoles(o => o.Roles.Add(new RoleDefinitionOptions
            {
                Name = BrowseNames.WellKnownRole_SecurityAdmin,
                Identities =
                {
                    new RoleIdentityMappingOptions
                    {
                        CriteriaType = IdentityCriteriaType.UserName,
                        Criteria = AdminUserName,
                    },
                },
            }));

        var host = builder.Build();
        await host.StartAsync(cancellationToken).ConfigureAwait(false);

        // The hosted server may still be binding its listener when StartAsync returns.
        await WaitUntilListeningAsync(options.HostName, port, TimeSpan.FromSeconds(30), cancellationToken).ConfigureAwait(false);
        return new PushTestServer(host, endpointUrl, pkiRoot);
    }

    private static async Task WriteAllAsync(
        string directory, string extension, IEnumerable<byte[]>? items, CancellationToken cancellationToken)
    {
        Directory.CreateDirectory(directory);
        foreach (var item in items ?? [])
        {
            var fileName = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(item)) + extension;
            await File.WriteAllBytesAsync(Path.Combine(directory, fileName), item, cancellationToken).ConfigureAwait(false);
        }
    }

    private static async Task WaitUntilListeningAsync(string hostName, int port, TimeSpan timeout, CancellationToken cancellationToken)
    {
        using var timeoutSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutSource.CancelAfter(timeout);
        for (var attempt = 0; ; attempt++)
        {
            try
            {
                // The listener may be bound to all interfaces or only to the host name's address.
                using var client = new System.Net.Sockets.TcpClient();
                await client.ConnectAsync(attempt % 2 == 0 ? "localhost" : hostName, port, timeoutSource.Token).ConfigureAwait(false);
                return;
            }
            catch (System.Net.Sockets.SocketException)
            {
                await Task.Delay(100, timeoutSource.Token).ConfigureAwait(false);
            }
        }
    }

    /// <inheritdoc />
    public async ValueTask DisposeAsync()
    {
        await _host.StopAsync().ConfigureAwait(false);
        _host.Dispose();
    }
}
