using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using k8s;
using k8s.Autorest;
using k8s.Models;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using OpcUaGdsPush.CertManager;
using OpcUaGdsPush.Operator.Entities;
using OpcUaGdsPush.Operator.Reconciliation;

namespace OpcUaGdsPush.Operator.Kubernetes;

/// <summary>Reads Secrets and ConfigMaps through the Kubernetes API.</summary>
internal sealed class ClusterResources(IKubernetes kubernetes, ReferenceIndex references) : IClusterResources
{
    public async Task<byte[]?> GetValueAsync(string kind, string @namespace, string name, string key, CancellationToken cancellationToken)
    {
        try
        {
            if (kind == "Secret")
            {
                var secret = await kubernetes.CoreV1.ReadNamespacedSecretAsync(name, @namespace, cancellationToken: cancellationToken).ConfigureAwait(false);
                references.Observe(kind, @namespace, name, secret.ResourceVersion());
                return secret.Data?.TryGetValue(key, out var value) == true ? value : null;
            }

            var configMap = await kubernetes.CoreV1.ReadNamespacedConfigMapAsync(name, @namespace, cancellationToken: cancellationToken).ConfigureAwait(false);
            references.Observe(kind, @namespace, name, configMap.ResourceVersion());
            if (configMap.Data?.TryGetValue(key, out var text) == true)
            {
                return Encoding.UTF8.GetBytes(text);
            }

            return configMap.BinaryData?.TryGetValue(key, out var binary) == true ? binary : null;
        }
        catch (HttpOperationException ex) when (ex.Response.StatusCode == HttpStatusCode.NotFound)
        {
            references.Observe(kind, @namespace, name, null);
            return null;
        }
    }
}

/// <summary>Creates a cert-manager signer whose requests are owned by the <see cref="V1Alpha1OpcUaServer"/>.</summary>
internal sealed class CertManagerSignerFactory(
    IKubernetes kubernetes, IOptions<OperatorOptions> options, TimeProvider timeProvider, ILoggerFactory loggerFactory) : ISignerFactory
{
    public ICertificateSigner Create(V1Alpha1OpcUaServer server) => new CertManagerSigner(
        kubernetes,
        new CertManagerSignerOptions
        {
            Namespace = server.Namespace(),
            IssuerRef = new IssuerReference(server.Spec.IssuerRef.Name, server.Spec.IssuerRef.Kind, server.Spec.IssuerRef.Group),
            NamePrefix = server.Name() + "-",
            KeepLast = options.Value.KeepCertificateRequests,
            Labels = new Dictionary<string, string> { ["opcuagdspush.dgmann.github.io/server"] = server.Name() },
            Owner = new V1OwnerReference
            {
                ApiVersion = server.ApiVersion,
                Kind = server.Kind,
                Name = server.Name(),
                Uid = server.Uid(),
                Controller = true,
                BlockOwnerDeletion = false,
            },
        },
        timeProvider,
        loggerFactory.CreateLogger<CertManagerSigner>());
}

/// <summary>
/// Loads the operator's OPC UA client certificate from a <c>kubernetes.io/tls</c> Secret, for example one
/// managed by a cert-manager Certificate. The Secret is read for every session, so renewals take effect
/// without a restart; the parsed certificate is cached per resource version.
/// </summary>
internal sealed class SecretClientIdentityProvider(
    IKubernetes kubernetes, IOptions<OperatorOptions> options, OperatorNamespace operatorNamespace) : IClientIdentityProvider, IDisposable
{
    private readonly SemaphoreSlim _lock = new(1, 1);
    private (string ResourceVersion, ClientIdentity Identity)? _cached;

    public async ValueTask<ClientIdentity> GetIdentityAsync(CancellationToken cancellationToken = default)
    {
        var name = options.Value.ClientCertificateSecret;
        var ns = options.Value.Namespace ?? operatorNamespace.Value;
        V1Secret secret;
        try
        {
            secret = await kubernetes.CoreV1.ReadNamespacedSecretAsync(name, ns, cancellationToken: cancellationToken).ConfigureAwait(false);
        }
        catch (HttpOperationException ex) when (ex.Response.StatusCode == HttpStatusCode.NotFound)
        {
            throw new GdsPushException(GdsPushErrorKind.AccessDenied, $"The client certificate Secret '{ns}/{name}' does not exist.", ex);
        }

        await _lock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_cached is { } cached && cached.ResourceVersion == secret.ResourceVersion())
            {
                return cached.Identity;
            }

            if (secret.Data?.TryGetValue("tls.crt", out var certificatePem) != true || secret.Data.TryGetValue("tls.key", out var keyPem) != true)
            {
                throw new GdsPushException(GdsPushErrorKind.AccessDenied, $"The Secret '{ns}/{name}' has no tls.crt and tls.key.");
            }

            // tls.crt may contain the chain; the first certificate is the client certificate.
            using var withKey = X509Certificate2.CreateFromPem(Encoding.ASCII.GetString(certificatePem!), Encoding.ASCII.GetString(keyPem!));
            var exportable = X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pkcs12), null);
            var identity = new ClientIdentity(exportable, options.Value.ApplicationName);
            _cached?.Identity.Certificate.Dispose();
            _cached = (secret.ResourceVersion(), identity);
            return identity;
        }
        finally
        {
            _lock.Release();
        }
    }

    public void Dispose()
    {
        _cached?.Identity.Certificate.Dispose();
        _lock.Dispose();
    }
}

/// <summary>The namespace the operator runs in.</summary>
internal sealed record OperatorNamespace(string Value)
{
    public static OperatorNamespace FromEnvironment()
    {
        var value = Environment.GetEnvironmentVariable("POD_NAMESPACE");
        if (string.IsNullOrEmpty(value) && File.Exists("/var/run/secrets/kubernetes.io/serviceaccount/namespace"))
        {
            value = File.ReadAllText("/var/run/secrets/kubernetes.io/serviceaccount/namespace").Trim();
        }

        return new OperatorNamespace(string.IsNullOrEmpty(value) ? "default" : value);
    }
}
