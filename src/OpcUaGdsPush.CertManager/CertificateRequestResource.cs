using System.Text.Json.Serialization;
using k8s;
using k8s.Models;

namespace OpcUaGdsPush.CertManager;

/// <summary>The parts of a cert-manager <c>CertificateRequest</c> (cert-manager.io/v1) the signer uses.</summary>
internal sealed class CertificateRequestResource : IKubernetesObject<V1ObjectMeta>
{
    public const string Group = "cert-manager.io";
    public const string Version = "v1";
    public const string Plural = "certificaterequests";

    [JsonPropertyName("apiVersion")]
    public string ApiVersion { get; set; } = $"{Group}/{Version}";

    [JsonPropertyName("kind")]
    public string Kind { get; set; } = "CertificateRequest";

    [JsonPropertyName("metadata")]
    public V1ObjectMeta Metadata { get; set; } = new();

    [JsonPropertyName("spec")]
    public CertificateRequestSpec Spec { get; set; } = new();

    [JsonPropertyName("status")]
    public CertificateRequestStatus? Status { get; set; }
}

internal sealed class CertificateRequestSpec
{
    /// <summary>PEM encoded CSR, base64 encoded as a Kubernetes byte field.</summary>
    [JsonPropertyName("request")]
    public byte[] Request { get; set; } = [];

    [JsonPropertyName("issuerRef")]
    public IssuerReferenceSpec IssuerRef { get; set; } = new();

    [JsonPropertyName("duration")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Duration { get; set; }

    [JsonPropertyName("usages")]
    public List<string> Usages { get; set; } = [];

    [JsonPropertyName("isCA")]
    public bool IsCA { get; set; }
}

internal sealed class IssuerReferenceSpec
{
    [JsonPropertyName("name")]
    public string Name { get; set; } = string.Empty;

    [JsonPropertyName("kind")]
    public string Kind { get; set; } = "Issuer";

    [JsonPropertyName("group")]
    public string Group { get; set; } = "cert-manager.io";
}

internal sealed class CertificateRequestStatus
{
    [JsonPropertyName("conditions")]
    public List<CertificateRequestCondition>? Conditions { get; set; }

    /// <summary>PEM bundle: the issued certificate, optionally followed by intermediates.</summary>
    [JsonPropertyName("certificate")]
    public byte[]? Certificate { get; set; }

    /// <summary>PEM encoded CA certificate, if the issuer reports it.</summary>
    [JsonPropertyName("ca")]
    public byte[]? Ca { get; set; }

    [JsonPropertyName("failureTime")]
    public DateTimeOffset? FailureTime { get; set; }
}

internal sealed class CertificateRequestCondition
{
    [JsonPropertyName("type")]
    public string Type { get; set; } = string.Empty;

    [JsonPropertyName("status")]
    public string Status { get; set; } = string.Empty;

    [JsonPropertyName("reason")]
    public string? Reason { get; set; }

    [JsonPropertyName("message")]
    public string? Message { get; set; }
}

internal sealed class CertificateRequestList : IKubernetesObject<V1ListMeta>, IItems<CertificateRequestResource>
{
    [JsonPropertyName("apiVersion")]
    public string ApiVersion { get; set; } = string.Empty;

    [JsonPropertyName("kind")]
    public string Kind { get; set; } = string.Empty;

    [JsonPropertyName("metadata")]
    public V1ListMeta Metadata { get; set; } = new();

    [JsonPropertyName("items")]
    public IList<CertificateRequestResource> Items { get; set; } = [];
}
