using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using k8s;
using k8s.Autorest;
using k8s.Models;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace OpcUaGdsPush.CertManager;

/// <summary>Reference to a cert-manager issuer.</summary>
/// <param name="Name">Name of the issuer.</param>
/// <param name="Kind"><c>Issuer</c>, <c>ClusterIssuer</c> or the kind of an external issuer.</param>
/// <param name="Group">API group of the issuer; <c>cert-manager.io</c> for the built-in issuers.</param>
public sealed record IssuerReference(string Name, string Kind = "Issuer", string Group = "cert-manager.io");

/// <summary>Settings for <see cref="CertManagerSigner"/>.</summary>
public sealed record CertManagerSignerOptions
{
    /// <summary>Namespace the <c>CertificateRequest</c> resources are created in.</summary>
    public required string Namespace { get; init; }

    /// <summary>Issuer that signs the requests.</summary>
    public required IssuerReference IssuerRef { get; init; }

    /// <summary>Prefix for the generated resource names. Default: <c>opcua-</c>.</summary>
    public string NamePrefix { get; init; } = "opcua-";

    /// <summary>Additional labels on every request.</summary>
    public IReadOnlyDictionary<string, string> Labels { get; init; } = new Dictionary<string, string>();

    /// <summary>Additional annotations on every request, for example for approver-policy.</summary>
    public IReadOnlyDictionary<string, string> Annotations { get; init; } = new Dictionary<string, string>();

    /// <summary>
    /// Owner of the requests, so that Kubernetes garbage-collects them with the owner. The owner must live
    /// in <see cref="Namespace"/>.
    /// </summary>
    public V1OwnerReference? Owner { get; init; }

    /// <summary>
    /// Number of completed requests to keep per ApplicationUri for traceability; older ones are deleted.
    /// 0 deletes every request as soon as it is completed. Default: 3.
    /// </summary>
    public int KeepLast { get; init; } = 3;

    /// <summary>Upper bound for the interval between status checks. Default: 5 seconds.</summary>
    public TimeSpan MaxPollInterval { get; init; } = TimeSpan.FromSeconds(5);
}

/// <summary>
/// Signs CSRs through cert-manager: creates one <c>CertificateRequest</c> per CSR and waits until it is
/// ready, denied or failed. Which backend the issuer uses (CA, Vault, step-ca, ...) does not matter.
/// </summary>
/// <remarks>
/// The request carries the usages OPC UA needs, including <c>content commitment</c> (nonRepudiation),
/// and the duration of the profile. Requests are labelled with <see cref="ManagedByLabel"/> and
/// <see cref="ApplicationLabel"/>; the ApplicationUri is stored in <see cref="ApplicationUriAnnotation"/>.
/// The service account needs <c>create</c>, <c>get</c>, <c>list</c> and <c>delete</c> on
/// <c>certificaterequests.cert-manager.io</c> in the namespace.
/// </remarks>
public sealed partial class CertManagerSigner : ICertificateSigner, IDisposable
{
    /// <summary>Label that marks requests created by this signer.</summary>
    public const string ManagedByLabel = "app.kubernetes.io/managed-by";

    /// <summary>Value of <see cref="ManagedByLabel"/>.</summary>
    public const string ManagedByValue = "opcua-gds-push";

    /// <summary>Label with a hash of the ApplicationUri, used to group the requests of one application.</summary>
    public const string ApplicationLabel = "opcuagdspush.dgmann.github.io/application";

    /// <summary>Annotation with the ApplicationUri of the request.</summary>
    public const string ApplicationUriAnnotation = "opcuagdspush.dgmann.github.io/application-uri";

    private readonly GenericClient _requests;
    private readonly CertManagerSignerOptions _options;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger _logger;

    /// <summary>Creates a signer.</summary>
    public CertManagerSigner(
        IKubernetes kubernetes,
        CertManagerSignerOptions options,
        TimeProvider? timeProvider = null,
        ILogger<CertManagerSigner>? logger = null)
    {
        ArgumentNullException.ThrowIfNull(kubernetes);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentException.ThrowIfNullOrEmpty(options.Namespace);
        ArgumentException.ThrowIfNullOrEmpty(options.IssuerRef.Name);
        ArgumentOutOfRangeException.ThrowIfNegative(options.KeepLast);
        _requests = new GenericClient(
            kubernetes, CertificateRequestResource.Group, CertificateRequestResource.Version, CertificateRequestResource.Plural,
            disposeClient: false);
        _options = options;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _logger = logger ?? NullLogger<CertManagerSigner>.Instance;
    }

    /// <inheritdoc />
    public async ValueTask<SigningResult> SignAsync(SigningRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var applicationLabel = ApplicationLabelValue(request.Profile.ApplicationUri);
        var created = await CallAsync(
            () => _requests.CreateNamespacedAsync(BuildResource(request, applicationLabel), _options.Namespace, cancellationToken),
            "create the CertificateRequest").ConfigureAwait(false);
        var name = created.Metadata.Name;
        LogCreated(_logger, _options.Namespace, name, request.Profile.ApplicationUri);

        var completed = false;
        try
        {
            var result = await WaitAsync(name, cancellationToken).ConfigureAwait(false);
            completed = true;
            return result;
        }
        catch (GdsPushException)
        {
            completed = true;
            throw;
        }
        finally
        {
            await CleanUpAsync(name, applicationLabel, deletePending: !completed).ConfigureAwait(false);
        }
    }

    /// <summary>Releases the resource client. The <see cref="IKubernetes"/> client passed in stays open.</summary>
    public void Dispose() => _requests.Dispose();

    internal static string FormatDuration(TimeSpan duration) =>
        string.Create(CultureInfo.InvariantCulture, $"{(long)duration.TotalHours}h{duration.Minutes}m{duration.Seconds}s");

    private static readonly (X509KeyUsageFlags Flag, string Name)[] KeyUsageNames =
    [
        (X509KeyUsageFlags.DigitalSignature, "digital signature"),
        (X509KeyUsageFlags.NonRepudiation, "content commitment"),
        (X509KeyUsageFlags.KeyEncipherment, "key encipherment"),
        (X509KeyUsageFlags.DataEncipherment, "data encipherment"),
        (X509KeyUsageFlags.KeyAgreement, "key agreement"),
        (X509KeyUsageFlags.KeyCertSign, "cert sign"),
        (X509KeyUsageFlags.CrlSign, "crl sign"),
        (X509KeyUsageFlags.EncipherOnly, "encipher only"),
        (X509KeyUsageFlags.DecipherOnly, "decipher only"),
    ];

    private static readonly Dictionary<string, string> ExtendedKeyUsageNames = new(StringComparer.Ordinal)
    {
        ["1.3.6.1.5.5.7.3.1"] = "server auth",
        ["1.3.6.1.5.5.7.3.2"] = "client auth",
        ["1.3.6.1.5.5.7.3.3"] = "code signing",
        ["1.3.6.1.5.5.7.3.4"] = "email protection",
        ["1.3.6.1.5.5.7.3.8"] = "timestamping",
        ["1.3.6.1.5.5.7.3.9"] = "ocsp signing",
    };

    /// <summary>
    /// The usages of the CertificateRequest. cert-manager refuses a request whose usages differ from the key
    /// usages and extended key usages the CSR asks for, so those are taken from the CSR when it has either
    /// extension; otherwise the usages OPC UA needs for the certificate type. Some devices ask for more than OPC UA
    /// needs, for example <c>cert sign</c>, or no extended key usages; the issuer decides what the
    /// certificate gets, and the core checks the result.
    /// </summary>
    internal static List<string> Usages(CertificateType type, ReadOnlySpan<byte> csr)
    {
        var defaults = Usages(type);
        CertificateRequest request;
        try
        {
            request = CertificateRequest.LoadSigningRequest(
                csr,
                HashAlgorithmName.SHA256,
                out _,
                // Only read here, to mirror them in the request; nothing is signed from this object.
                CertificateRequestLoadOptions.SkipSignatureValidation | CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);
        }
        catch (CryptographicException)
        {
            // The issuer rejects a malformed CSR with a clearer message.
            return defaults;
        }

        var keyUsage = request.CertificateExtensions.OfType<X509KeyUsageExtension>().FirstOrDefault();
        var extendedKeyUsage = request.CertificateExtensions.OfType<X509EnhancedKeyUsageExtension>().FirstOrDefault();
        if (keyUsage is null && extendedKeyUsage is null)
        {
            return defaults;
        }

        // cert-manager compares both lists once the CSR has either extension; a missing one counts as empty.
        var usages = keyUsage is null
            ? []
            : KeyUsageNames.Where(k => keyUsage.KeyUsages.HasFlag(k.Flag)).Select(k => k.Name).ToList();
        if (extendedKeyUsage is not null)
        {
            usages.AddRange(extendedKeyUsage.EnhancedKeyUsages.Cast<Oid>()
                .Select(o => ExtendedKeyUsageNames.GetValueOrDefault(o.Value ?? string.Empty))
                .OfType<string>());
        }

        return usages;
    }

    internal static List<string> Usages(CertificateType type)
    {
        List<string> usages = ["digital signature", "content commitment"];
        if (type == CertificateType.RsaSha256)
        {
            usages.Add("key encipherment");
            usages.Add("data encipherment");
        }

        usages.Add("server auth");
        usages.Add("client auth");
        return usages;
    }

    private static string ApplicationLabelValue(string applicationUri) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(applicationUri)))[..40];

    private CertificateRequestResource BuildResource(SigningRequest request, string applicationLabel)
    {
        var labels = new Dictionary<string, string>(_options.Labels, StringComparer.Ordinal)
        {
            [ManagedByLabel] = ManagedByValue,
            [ApplicationLabel] = applicationLabel,
        };
        var annotations = new Dictionary<string, string>(_options.Annotations, StringComparer.Ordinal)
        {
            [ApplicationUriAnnotation] = request.Profile.ApplicationUri,
        };

        return new CertificateRequestResource
        {
            Metadata = new V1ObjectMeta
            {
                GenerateName = _options.NamePrefix,
                NamespaceProperty = _options.Namespace,
                Labels = labels,
                Annotations = annotations,
                OwnerReferences = _options.Owner is { } owner ? [owner] : null,
            },
            Spec = new CertificateRequestSpec
            {
                Request = Encoding.ASCII.GetBytes(PemEncoding.WriteString("CERTIFICATE REQUEST", request.Csr.Span)),
                IssuerRef = new IssuerReferenceSpec
                {
                    Name = _options.IssuerRef.Name,
                    Kind = _options.IssuerRef.Kind,
                    Group = _options.IssuerRef.Group,
                },
                Duration = FormatDuration(request.Profile.Lifetime),
                Usages = Usages(request.Profile.CertificateType, request.Csr.Span),
            },
        };
    }

    private async Task<SigningResult> WaitAsync(string name, CancellationToken cancellationToken)
    {
        var delay = TimeSpan.FromMilliseconds(250);
        while (true)
        {
            var resource = await CallAsync(
                () => _requests.ReadNamespacedAsync<CertificateRequestResource>(_options.Namespace, name, cancellationToken),
                "read the CertificateRequest").ConfigureAwait(false);
            if (Evaluate(name, resource.Status) is { } result)
            {
                LogIssued(_logger, _options.Namespace, name, result.Certificate.Thumbprint);
                return result;
            }

            await Task.Delay(delay, _timeProvider, cancellationToken).ConfigureAwait(false);
            delay = TimeSpan.FromTicks(Math.Min(delay.Ticks * 2, _options.MaxPollInterval.Ticks));
        }
    }

    /// <summary>Returns the result when the request is ready, throws when it is denied or failed, null while pending.</summary>
    internal static SigningResult? Evaluate(string name, CertificateRequestStatus? status)
    {
        var conditions = status?.Conditions ?? [];
        if (Find(conditions, "Denied") is { Status: "True" } denied)
        {
            throw Rejected(name, "was denied", denied);
        }

        if (Find(conditions, "InvalidRequest") is { Status: "True" } invalid)
        {
            throw Rejected(name, "is invalid", invalid);
        }

        var ready = Find(conditions, "Ready");
        if (ready is { Status: "False", Reason: "Failed" or "Denied" })
        {
            throw Rejected(name, "failed", ready);
        }

        if (ready is not { Status: "True" } || status?.Certificate is not { Length: > 0 } bundle)
        {
            return null;
        }

        return ParseResult(name, bundle, status.Ca);
    }

    private static SigningResult ParseResult(string name, byte[] bundle, byte[]? ca)
    {
        var certificates = new X509Certificate2Collection();
        try
        {
            certificates.ImportFromPem(Encoding.ASCII.GetString(bundle));
            if (certificates.Count == 0)
            {
                throw new CryptographicException("The bundle contains no certificate.");
            }

            var chain = certificates.Skip(1).ToList();
            if (ca is { Length: > 0 })
            {
                var caCertificates = new X509Certificate2Collection();
                caCertificates.ImportFromPem(Encoding.ASCII.GetString(ca));
                foreach (var caCertificate in caCertificates)
                {
                    if (caCertificate.Thumbprint == certificates[0].Thumbprint || chain.Any(c => c.Thumbprint == caCertificate.Thumbprint))
                    {
                        caCertificate.Dispose();
                    }
                    else
                    {
                        chain.Add(caCertificate);
                    }
                }
            }

            return new SigningResult(certificates[0], chain);
        }
        catch (CryptographicException ex)
        {
            foreach (var certificate in certificates)
            {
                certificate.Dispose();
            }

            throw new GdsPushException(
                GdsPushErrorKind.SignerRejected, $"CertificateRequest '{name}' returned an unreadable certificate: {ex.Message}", ex);
        }
    }

    private static CertificateRequestCondition? Find(List<CertificateRequestCondition> conditions, string type) =>
        conditions.FirstOrDefault(c => string.Equals(c.Type, type, StringComparison.Ordinal));

    private static GdsPushException Rejected(string name, string what, CertificateRequestCondition condition) =>
        new(GdsPushErrorKind.SignerRejected, $"CertificateRequest '{name}' {what}: {condition.Reason}: {condition.Message}");

    private async Task CleanUpAsync(string name, string applicationLabel, bool deletePending)
    {
        // The caller's token may already be cancelled; cleanup gets its own budget.
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        try
        {
            if (deletePending || _options.KeepLast == 0)
            {
                await DeleteAsync(name, timeout.Token).ConfigureAwait(false);
                return;
            }

            var list = await _requests.ListNamespacedAsync<CertificateRequestList>(
                _options.Namespace,
                labelSelector: $"{ManagedByLabel}={ManagedByValue},{ApplicationLabel}={applicationLabel}",
                cancel: timeout.Token).ConfigureAwait(false);
            var expired = list.Items
                .OrderByDescending(r => r.Metadata.CreationTimestamp ?? DateTime.MinValue)
                .ThenByDescending(r => r.Metadata.Name, StringComparer.Ordinal)
                .Skip(_options.KeepLast);
            foreach (var resource in expired)
            {
                await DeleteAsync(resource.Metadata.Name, timeout.Token).ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is HttpOperationException or HttpRequestException or OperationCanceledException)
        {
            LogCleanupFailed(_logger, _options.Namespace, name, ex);
        }
    }

    private async Task DeleteAsync(string name, CancellationToken cancellationToken)
    {
        try
        {
            await _requests.DeleteNamespacedAsync<V1Status>(_options.Namespace, name, cancellationToken).ConfigureAwait(false);
        }
        catch (HttpOperationException ex) when (ex.Response.StatusCode == HttpStatusCode.NotFound)
        {
            // Already gone.
        }
    }

    private static async Task<T> CallAsync<T>(Func<Task<T>> call, string operation)
    {
        try
        {
            return await call().ConfigureAwait(false);
        }
        catch (HttpOperationException ex)
        {
            // The status in the body says why, for example which admission webhook denied the request.
            var reason = StatusMessage(ex.Response.Content) is { } message ? $": {message}" : ".";
            throw new GdsPushException(
                GdsPushErrorKind.SignerRejected,
                $"Failed to {operation}: the Kubernetes API answered {(int)ex.Response.StatusCode} {ex.Response.ReasonPhrase}{reason}",
                ex);
        }
        catch (HttpRequestException ex)
        {
            throw new GdsPushException(GdsPushErrorKind.SignerRejected, $"Failed to {operation}: {ex.Message}", ex);
        }
    }

    private static string? StatusMessage(string? content)
    {
        if (string.IsNullOrEmpty(content))
        {
            return null;
        }

        try
        {
            return KubernetesJson.Deserialize<V1Status>(content)?.Message is { Length: > 0 } message ? message : null;
        }
        catch (System.Text.Json.JsonException)
        {
            return null;
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Created CertificateRequest {Namespace}/{Name} for {ApplicationUri}.")]
    private static partial void LogCreated(ILogger logger, string @namespace, string name, string applicationUri);

    [LoggerMessage(Level = LogLevel.Information, Message = "CertificateRequest {Namespace}/{Name} issued certificate {Thumbprint}.")]
    private static partial void LogIssued(ILogger logger, string @namespace, string name, string thumbprint);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Cleaning up CertificateRequests after {Namespace}/{Name} failed.")]
    private static partial void LogCleanupFailed(ILogger logger, string @namespace, string name, Exception exception);
}
