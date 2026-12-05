using OpcUaGdsPush.Operator.Entities;

namespace OpcUaGdsPush.Operator.Reconciliation;

/// <summary>Reads the Secrets and ConfigMaps an <see cref="V1Alpha1OpcUaServer"/> refers to.</summary>
internal interface IClusterResources
{
    /// <summary>Returns the value of a key in a Secret or ConfigMap, or null if the object or key does not exist.</summary>
    Task<byte[]?> GetValueAsync(string kind, string @namespace, string name, string key, CancellationToken cancellationToken);
}

/// <summary>Creates the signer for a server, for example a cert-manager signer owned by the resource.</summary>
internal interface ISignerFactory
{
    ICertificateSigner Create(V1Alpha1OpcUaServer server);
}

/// <summary>The spec refers to something missing or invalid; retrying only helps after the user fixes it.</summary>
internal sealed class InvalidConfigurationException(string message) : Exception(message);

/// <summary>An event to publish on the resource.</summary>
internal sealed record OperatorEvent(string Reason, string Message, bool Warning = false);

/// <summary>Outcome of one reconciliation.</summary>
internal sealed record ReconcileOutcome(OpcUaServerStatus Status, TimeSpan? RequeueAfter, IReadOnlyList<OperatorEvent> Events);

/// <summary>Settings of the operator.</summary>
internal sealed class OperatorOptions
{
    /// <summary>Name of the Secret (type kubernetes.io/tls) with the operator's OPC UA client certificate.</summary>
    public string ClientCertificateSecret { get; set; } = "opcua-gds-push-client";

    /// <summary>Namespace of the client certificate Secret; default: the operator's namespace.</summary>
    public string? Namespace { get; set; }

    /// <summary>Application name the operator presents to servers.</summary>
    public string ApplicationName { get; set; } = "OpcUaGdsPush Operator";

    /// <summary>Working directory for the per-session client PKI; use a memory-backed volume.</summary>
    public string? WorkingDirectory { get; set; }

    /// <summary>Completed CertificateRequests kept per server.</summary>
    public int KeepCertificateRequests { get; set; } = 3;

    /// <summary>Longest time between two checks of a healthy server.</summary>
    public TimeSpan MaxRequeueInterval { get; set; } = TimeSpan.FromHours(12);

    /// <summary>
    /// How often the referenced Secrets and ConfigMaps are checked for changes; zero turns the check off.
    /// A round takes longer when <see cref="ReferenceChecksPerSecond"/> limits it.
    /// </summary>
    public TimeSpan ReferenceCheckInterval { get; set; } = TimeSpan.FromMinutes(1);

    /// <summary>Upper limit of API requests per second for the reference check.</summary>
    public double ReferenceChecksPerSecond { get; set; } = 5;
}
