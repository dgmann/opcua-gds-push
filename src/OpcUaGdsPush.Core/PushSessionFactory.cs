using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Opc.Ua;
using Opc.Ua.Client;
using Opc.Ua.Configuration;
using Opc.Ua.Gds.Client;
using Opc.Ua.Security.Certificates;
using OpcUaGdsPush.Internal;

namespace OpcUaGdsPush;

/// <summary>Settings for <see cref="PushSessionFactory"/>.</summary>
public sealed record PushSessionOptions
{
    /// <summary>
    /// Directory for the per-session PKI of the OPC UA client (client certificate with key, trusted CAs,
    /// CRLs). Each session uses a private subdirectory that is deleted when the session is disposed.
    /// Default: a directory below the system temp path. Use a memory-backed volume where available.
    /// </summary>
    public string? WorkingDirectory { get; init; }

    /// <summary>Upper limit for the encoded trust list when the server does not announce one. Default: 1 MiB.</summary>
    public long MaxTrustListSize { get; init; } = 1024 * 1024;

    /// <summary>Timeout of a single OPC UA service call. Default: 30 seconds.</summary>
    public TimeSpan OperationTimeout { get; init; } = TimeSpan.FromSeconds(30);
}

/// <summary>
/// Opens push sessions with the OPC Foundation UA-.NETStandard client: SignAndEncrypt, user name
/// token, server certificate checked against <see cref="PushTarget.ServerTrust"/>.
/// </summary>
public sealed partial class PushSessionFactory : IPushSessionFactory
{
    private readonly IClientIdentityProvider _identityProvider;
    private readonly PushSessionOptions _options;
    private readonly ILoggerFactory _loggerFactory;
    private readonly ILogger _logger;

    /// <summary>Creates a factory.</summary>
    public PushSessionFactory(
        IClientIdentityProvider identityProvider,
        PushSessionOptions? options = null,
        ILoggerFactory? loggerFactory = null)
    {
        ArgumentNullException.ThrowIfNull(identityProvider);
        _identityProvider = identityProvider;
        _options = options ?? new PushSessionOptions();
        _loggerFactory = loggerFactory ?? NullLoggerFactory.Instance;
        _logger = _loggerFactory.CreateLogger<PushSessionFactory>();
    }

    /// <inheritdoc />
    public async ValueTask<IPushSession> OpenAsync(PushTarget target, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(target);
        using var activity = GdsPushDiagnostics.ActivitySource.StartActivity("OpcUaGdsPush.OpenSession");
        activity?.SetTag("server.address", target.EndpointUrl.Host);

        var identity = await _identityProvider.GetIdentityAsync(cancellationToken).ConfigureAwait(false);
        var pki = ClientPki.Create(_options.WorkingDirectory);
        ServerPushConfigurationClient? client = null;
        try
        {
            var configuration = await CreateConfigurationAsync(identity, pki, target.ServerTrust, cancellationToken).ConfigureAwait(false);
            client = new ServerPushConfigurationClient(configuration)
            {
                AdminCredentials = new UserIdentity(
                    target.Credentials.UserName, Encoding.UTF8.GetBytes(target.Credentials.Password)),
            };

            await StackErrors.RunAsync(
                () => client.ConnectAsync(target.EndpointUrl.AbsoluteUri, cancellationToken).AsTask(),
                "connect").ConfigureAwait(false);

            var session = client.Session
                ?? throw new GdsPushException(GdsPushErrorKind.Unreachable, "The client did not open a session.");
            if (session.Endpoint.SecurityMode != MessageSecurityMode.SignAndEncrypt)
            {
                throw new GdsPushException(
                    GdsPushErrorKind.AccessDenied,
                    $"The server offers no SignAndEncrypt endpoint; the session uses {session.Endpoint.SecurityMode}.");
            }

            var maxTrustListSize = await ReadMaxTrustListSizeAsync(session, cancellationToken).ConfigureAwait(false);
            LogConnected(_logger, target.EndpointUrl, session.Endpoint.SecurityPolicyUri ?? "unknown");
            // The endpoint carries the server certificate followed by its chain; keep the leaf only.
            var chain = session.Endpoint.ServerCertificate.ToArray();
            var leaf = new System.Formats.Asn1.AsnReader(chain, System.Formats.Asn1.AsnEncodingRules.DER).ReadEncodedValue().ToArray();
            var result = new PushSession(client, pki, maxTrustListSize, leaf);
            client = null;
            pki = null;
            return result;
        }
        finally
        {
            if (client is not null)
            {
                await client.DisposeAsync().ConfigureAwait(false);
            }

            pki?.Dispose();
        }
    }

    private async Task<ApplicationConfiguration> CreateConfigurationAsync(
        ClientIdentity identity, ClientPki pki, ServerTrust trust, CancellationToken cancellationToken)
    {
        var telemetry = new StackTelemetry(_loggerFactory);
        var application = new ApplicationInstance(telemetry)
        {
            ApplicationName = identity.ApplicationName,
            ApplicationType = ApplicationType.Client,
        };

        ArrayOf<CertificateIdentifier> certificates =
        [
            new CertificateIdentifier
            {
                StoreType = CertificateStoreType.Directory,
                StorePath = pki.OwnStore,
                SubjectName = identity.Certificate.Subject,
                Thumbprint = identity.Certificate.Thumbprint,
                CertificateType = CertificateTypes.ToNodeId(CertificateTypes.FromKey(identity.Certificate)),
            },
        ];

        var configuration = await application
            .Build(identity.ApplicationUri, "urn:opcua-gds-push")
            .AsClient()
            .SetDefaultSessionTimeout(60_000)
            .AddSecurityConfiguration(certificates, pki.Root, pki.RejectedStore)
            .SetAutoAcceptUntrustedCertificates(false)
            .CreateAsync(cancellationToken)
            .ConfigureAwait(false);

        configuration.TransportQuotas?.OperationTimeout = (int)_options.OperationTimeout.TotalMilliseconds;
        await PopulateStoresAsync(telemetry, pki, identity, trust, configuration.SecurityConfiguration).ConfigureAwait(false);
        var hasCertificate = await application
            .CheckApplicationInstanceCertificatesAsync(true, ct: cancellationToken)
            .ConfigureAwait(false);
        if (!hasCertificate)
        {
            throw new InvalidOperationException("The client certificate could not be loaded.");
        }

        if (trust.PinnedFingerprints.Count > 0 && configuration.CertificateManager is { } manager)
        {
            var pins = trust.PinnedFingerprints.ToHashSet(StringComparer.Ordinal);
            var logger = _logger;
            manager.AcceptError = (certificate, error) =>
            {
                if (error.StatusCode != StatusCodes.BadCertificateUntrusted
                    || !pins.Contains(ServerTrust.Fingerprint(certificate.RawData)))
                {
                    return false;
                }

                LogAcceptedPinnedCertificate(logger, certificate.Subject);
                return true;
            };
        }

        return configuration;
    }

    private static async Task PopulateStoresAsync(
        ITelemetryContext telemetry, ClientPki pki, ClientIdentity identity, ServerTrust trust, SecurityConfiguration security)
    {
        using (var own = new DirectoryCertificateStore(telemetry))
        {
            own.Open(pki.OwnStore, noPrivateKeys: false);

            // Certificate takes ownership of the X509Certificate2 it wraps, so it gets a copy.
            var copy = X509CertificateLoader.LoadPkcs12(identity.Certificate.Export(X509ContentType.Pkcs12), null);
            using var certificate = Certificate.From(copy);
            await own.AddAsync(certificate).ConfigureAwait(false);
        }

        using var trusted = new DirectoryCertificateStore(telemetry);
        trusted.Open(security.TrustedPeerCertificates.StorePath!, noPrivateKeys: true);
        foreach (var ca in trust.CertificateAuthorities)
        {
            using var certificate = Certificate.FromRawData(ca.RawData);
            await trusted.AddAsync(certificate).ConfigureAwait(false);
        }

        foreach (var crl in trust.Crls)
        {
            await trusted.AddCRLAsync(new X509CRL(crl.RawData.ToArray())).ConfigureAwait(false);
        }
    }

    private async Task<long> ReadMaxTrustListSizeAsync(ISession session, CancellationToken cancellationToken)
    {
        try
        {
            var value = await session.ReadValueAsync<uint>(VariableIds.ServerConfiguration_MaxTrustListSize, cancellationToken)
                .ConfigureAwait(false);
            return value == 0 ? _options.MaxTrustListSize : Math.Min(value, _options.MaxTrustListSize);
        }
        catch (ServiceResultException)
        {
            // MaxTrustListSize is optional.
            return _options.MaxTrustListSize;
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Connected to {EndpointUrl} with {SecurityPolicy}.")]
    private static partial void LogConnected(ILogger logger, Uri endpointUrl, string securityPolicy);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Accepted the untrusted server certificate '{Subject}' because its fingerprint is pinned.")]
    private static partial void LogAcceptedPinnedCertificate(ILogger logger, string subject);

    private sealed class StackTelemetry(ILoggerFactory loggerFactory) : TelemetryContextBase(loggerFactory);

    private sealed class PushSession(
        ServerPushConfigurationClient client, ClientPki pki, long maxTrustListSize, byte[] serverCertificate) : IPushSession
    {
        public ReadOnlyMemory<byte> ServerCertificate => serverCertificate;

        public ValueTask<IReadOnlyList<InstalledCertificate>> GetCertificatesAsync(CancellationToken cancellationToken = default) =>
            StackErrors.RunAsync<IReadOnlyList<InstalledCertificate>>(async () =>
            {
                var (types, certificates) = await client
                    .GetCertificatesAsync(client.DefaultApplicationGroup, cancellationToken).ConfigureAwait(false);
                var typeList = types.ToArray() ?? [];
                var certificateList = certificates.ToArray() ?? [];
                return typeList
                    .Zip(certificateList, (type, certificate) => new InstalledCertificate(
                        CertificateTypes.FromNodeId(type), type.ToString(), certificate.ToArray()))
                    .ToList();
            }, "GetCertificates");

        public ValueTask<TrustListContent> ReadTrustListAsync(CancellationToken cancellationToken = default) =>
            StackErrors.RunAsync(async () =>
            {
                var trustList = await client
                    .ReadTrustListAsync(client.DefaultApplicationGroup, TrustListMasks.All, maxTrustListSize, cancellationToken)
                    .ConfigureAwait(false);
                return TrustLists.FromStack(trustList);
            }, "read the trust list");

        public ValueTask<bool> WriteTrustListAsync(TrustListContent trustList, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(trustList);
            return StackErrors.RunAsync(
                () => client.UpdateTrustListAsync(
                    client.DefaultApplicationGroup, TrustLists.ToStack(trustList), maxTrustListSize, cancellationToken).AsTask(),
                "write the trust list");
        }

        public ValueTask<byte[]> CreateSigningRequestAsync(
            CertificateType certificateType, string subject, bool regenerateKey, CancellationToken cancellationToken = default) =>
            StackErrors.RunAsync(async () =>
            {
                var csr = await client.CreateSigningRequestAsync(
                    client.DefaultApplicationGroup,
                    CertificateTypes.ToNodeId(certificateType),
                    SubjectNames.ToOpcUaFormat(subject),
                    regenerateKey,
                    ByteString.From(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)),
                    cancellationToken).ConfigureAwait(false);
                return csr.ToArray();
            }, "create the signing request");

        public ValueTask<bool> UpdateCertificateAsync(
            CertificateType certificateType,
            X509Certificate2 certificate,
            IReadOnlyList<X509Certificate2> issuerChain,
            CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(certificate);
            ArgumentNullException.ThrowIfNull(issuerChain);
            ArrayOf<ByteString> issuers = issuerChain.Select(c => ByteString.From(c.RawData)).ToArray();
            return StackErrors.RunAsync(
                () => client.UpdateCertificateAsync(
                    client.DefaultApplicationGroup,
                    CertificateTypes.ToNodeId(certificateType),
                    ByteString.From(certificate.RawData),
                    string.Empty,
                    ByteString.Empty,
                    issuers,
                    cancellationToken).AsTask(),
                "update the certificate",
                GdsPushErrorKind.ApplyFailed);
        }

        public ValueTask ApplyChangesAsync(CancellationToken cancellationToken = default) =>
            StackErrors.RunAsync(
                () => client.ApplyChangesAsync(cancellationToken).AsTask(), "apply the changes", GdsPushErrorKind.ApplyFailed);

        public ValueTask CancelChangesAsync(CancellationToken cancellationToken = default) =>
            StackErrors.RunAsync(() => client.CancelChangesAsync(cancellationToken).AsTask(), "cancel the changes");

        public async ValueTask DisposeAsync()
        {
            try
            {
                await client.DisposeAsync().ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is ServiceResultException or SocketException or IOException)
            {
                // The server may already have closed the channel, for example after ApplyChanges.
            }
            finally
            {
                pki.Dispose();
            }
        }
    }
}
