using System.Collections.Concurrent;
using System.Net;
using k8s;
using k8s.Autorest;
using k8s.Models;
using KubeOps.Abstractions.Reconciliation;
using KubeOps.Abstractions.Reconciliation.Queue;
using KubeOps.KubernetesClient;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using OpcUaGdsPush.Operator.Entities;
using OpcUaGdsPush.Operator.Reconciliation;

namespace OpcUaGdsPush.Operator.Kubernetes;

/// <summary>
/// Which <see cref="V1Alpha1OpcUaServer"/>s refer to which Secrets and ConfigMaps. Updated on every
/// reconciliation, so it covers every resource the operator has reconciled since it started.
/// </summary>
internal sealed class ReferenceIndex
{
    private readonly ConcurrentDictionary<ObjectKey, ConcurrentDictionary<string, byte>> _servers = new();
    private readonly ConcurrentDictionary<(string Namespace, string Name), ObjectKey[]> _references = new();
    private readonly ConcurrentDictionary<ObjectKey, string> _observed = new();

    public void Update(V1Alpha1OpcUaServer server)
    {
        var ns = server.Namespace();
        var name = server.Name();
        var spec = server.Spec;
        var references = new List<ObjectKey>
        {
            new("Secret", ns, spec.CredentialsSecretRef.Name),
            new(spec.TrustList.CaBundleRef.Kind, ns, spec.TrustList.CaBundleRef.Name),
        };
        if (spec.TrustList.AdditionalCertificatesRef is { } additional)
        {
            references.Add(new(additional.Kind, ns, additional.Name));
        }

        Remove(ns, name);
        _references[(ns, name)] = [.. references];
        foreach (var reference in references)
        {
            _servers.GetOrAdd(reference, _ => new())[name] = 0;
        }
    }

    public void Remove(string @namespace, string name)
    {
        if (!_references.TryRemove((@namespace, name), out var old))
        {
            return;
        }

        foreach (var reference in old)
        {
            if (_servers.TryGetValue(reference, out var servers))
            {
                servers.TryRemove(name, out _);
                if (servers.IsEmpty)
                {
                    _observed.TryRemove(reference, out _);
                }
            }
        }
    }

    /// <summary>
    /// Records the resource version of an object as read by the reconciler, or an empty string if it
    /// was missing. Changes are detected against this version, so none is lost between the
    /// reconciliation and the next check.
    /// </summary>
    public void Observe(string kind, string @namespace, string name, string? resourceVersion) =>
        _observed[new(kind, @namespace, name)] = resourceVersion ?? string.Empty;

    /// <summary>The version last recorded with <see cref="Observe"/>, or null if none was.</summary>
    public string? ObservedVersion(ObjectKey reference) => _observed.TryGetValue(reference, out var version) ? version : null;

    /// <summary>Names of the servers in the object's namespace that refer to it.</summary>
    public IReadOnlyList<string> ServersReferencing(ObjectKey reference) =>
        _servers.TryGetValue(reference, out var servers) ? [.. servers.Keys] : [];

    /// <summary>All objects at least one server refers to.</summary>
    public IReadOnlyList<ObjectKey> References() => [.. _servers.Where(p => !p.Value.IsEmpty).Select(p => p.Key)];

    internal readonly record struct ObjectKey(string Kind, string Namespace, string Name);
}

/// <summary>
/// Checks the Secrets and ConfigMaps that <see cref="V1Alpha1OpcUaServer"/>s refer to, and reconciles a
/// server when one of them changed, so that a new CA bundle or new credentials apply soon instead of at
/// the next scheduled check.
/// </summary>
/// <remarks>
/// Each distinct object costs one metadata-only <c>get</c> per round, and the rounds are limited to
/// <see cref="OperatorOptions.ReferenceChecksPerSecond"/>, so many objects lengthen the round instead
/// of raising the load on the API server. A watch would need <c>list</c> on Secrets, which RBAC cannot
/// restrict to metadata: it would allow the operator to read every Secret.
/// </remarks>
internal sealed partial class ReferenceWatcher(
    IKubernetes kubernetes,
    IKubernetesClient client,
    ReferenceIndex index,
    EntityQueue<V1Alpha1OpcUaServer> queue,
    IOptions<OperatorOptions> options,
    TimeProvider time,
    ILogger<ReferenceWatcher> logger) : BackgroundService
{
    // Ask the API server for metadata only (PartialObjectMetadata), falling back to the full object.
    private const string MetadataOnly = "application/json;as=PartialObjectMetadata;g=meta.k8s.io;v=v1,application/json";

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var interval = options.Value.ReferenceCheckInterval;
        if (interval <= TimeSpan.Zero)
        {
            return;
        }

        while (!stoppingToken.IsCancellationRequested)
        {
            var started = time.GetTimestamp();
            try
            {
                await CheckAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }

            var remaining = interval - time.GetElapsedTime(started);
            if (remaining > TimeSpan.Zero)
            {
                await Task.Delay(remaining, time, stoppingToken).ConfigureAwait(false);
            }
        }
    }

    /// <summary>Compares every referenced object with the version the reconciler read last.</summary>
    internal async Task CheckAsync(CancellationToken cancellationToken)
    {
        var references = index.References();
        var pause = TimeSpan.FromSeconds(1 / Math.Max(options.Value.ReferenceChecksPerSecond, 0.01));
        for (var i = 0; i < references.Count; i++)
        {
            if (i > 0)
            {
                await Task.Delay(pause, time, cancellationToken).ConfigureAwait(false);
            }

            var reference = references[i];
            string version;
            try
            {
                version = await ResourceVersionAsync(reference, cancellationToken).ConfigureAwait(false) ?? string.Empty;
            }
            catch (Exception ex) when (ex is HttpOperationException or HttpRequestException or IOException)
            {
                LogCheckFailed(logger, reference.Kind, reference.Namespace, reference.Name, ex);
                continue;
            }

            var observed = index.ObservedVersion(reference);
            if (observed == version)
            {
                continue;
            }

            // Record the version now, so that the change triggers one reconciliation, not one per round.
            index.Observe(reference.Kind, reference.Namespace, reference.Name, version);
            if (observed is not null)
            {
                await OnChangedAsync(reference, cancellationToken).ConfigureAwait(false);
            }
        }
    }

    private async Task OnChangedAsync(ReferenceIndex.ObjectKey reference, CancellationToken cancellationToken)
    {
        foreach (var serverName in index.ServersReferencing(reference))
        {
            var server = await client.GetAsync<V1Alpha1OpcUaServer>(serverName, reference.Namespace, cancellationToken).ConfigureAwait(false);
            if (server is null)
            {
                index.Remove(reference.Namespace, serverName);
                continue;
            }

            LogReferenceChanged(logger, reference.Kind, reference.Namespace, reference.Name, serverName);
            await queue(server, ReconciliationType.Modified, ReconciliationTriggerSource.Operator, TimeSpan.Zero, 0, cancellationToken)
                .ConfigureAwait(false);
        }
    }

    /// <summary>The object's resource version, or null if it does not exist.</summary>
    private async Task<string?> ResourceVersionAsync(ReferenceIndex.ObjectKey reference, CancellationToken cancellationToken)
    {
        var headers = new Dictionary<string, IReadOnlyList<string>> { ["Accept"] = [MetadataOnly] };
        try
        {
            if (reference.Kind == "Secret")
            {
                using var secret = await kubernetes.CoreV1.ReadNamespacedSecretWithHttpMessagesAsync(
                    reference.Name, reference.Namespace, customHeaders: headers, cancellationToken: cancellationToken).ConfigureAwait(false);
                return secret.Body.ResourceVersion();
            }

            using var configMap = await kubernetes.CoreV1.ReadNamespacedConfigMapWithHttpMessagesAsync(
                reference.Name, reference.Namespace, customHeaders: headers, cancellationToken: cancellationToken).ConfigureAwait(false);
            return configMap.Body.ResourceVersion();
        }
        catch (HttpOperationException ex) when (ex.Response.StatusCode == HttpStatusCode.NotFound)
        {
            return null;
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "{Kind} {Namespace}/{Name} changed; reconciling {Server}.")]
    private static partial void LogReferenceChanged(ILogger logger, string kind, string @namespace, string name, string server);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Checking {Kind} {Namespace}/{Name} failed.")]
    private static partial void LogCheckFailed(ILogger logger, string kind, string @namespace, string name, Exception exception);
}
