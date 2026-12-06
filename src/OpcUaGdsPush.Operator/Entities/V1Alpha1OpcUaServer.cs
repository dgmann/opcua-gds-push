using System.Text.Json.Serialization;
using k8s.Models;
using KubeOps.Abstractions.Entities;
using KubeOps.Abstractions.Entities.Attributes;

namespace OpcUaGdsPush.Operator.Entities;

/// <summary>An OPC UA server whose application certificate and trust list the operator manages.</summary>
[KubernetesEntity(Group = Group, ApiVersion = "v1alpha1", Kind = "OpcUaServer", PluralName = "opcuaservers")]
[KubernetesEntityShortNames("opcua")]
[GenericAdditionalPrinterColumn(".spec.endpointUrl", "Endpoint", "string")]
[GenericAdditionalPrinterColumn(".status.conditions[?(@.type==\"Ready\")].status", "Ready", "string")]
[GenericAdditionalPrinterColumn(".status.conditions[?(@.type==\"Ready\")].reason", "Reason", "string")]
[GenericAdditionalPrinterColumn(".status.certificate.notAfter", "Expires", "string")]
[GenericAdditionalPrinterColumn(".metadata.creationTimestamp", "Age", "date")]
[Description("An OPC UA server whose application certificate and trust list are managed through the push model of OPC 10000-12.")]
public sealed class V1Alpha1OpcUaServer : CustomKubernetesEntity<OpcUaServerSpec, OpcUaServerStatus>
{
    /// <summary>API group of the operator's resources.</summary>
    public const string Group = "opcuagdspush.dgmann.github.io";
}

/// <summary>Desired state of an OPC UA server.</summary>
public sealed class OpcUaServerSpec
{
    [Required]
    [Description("Endpoint URL of the server, for example opc.tcp://press4.example.test:4840.")]
    [Pattern("^opc\\.tcp://.+")]
    [JsonPropertyName("endpointUrl")]
    public string EndpointUrl { get; set; } = string.Empty;

    [Required]
    [Description("ApplicationUri of the server. It must match the URI the server puts into its CSR.")]
    [Pattern("^[A-Za-z][A-Za-z0-9+.-]*:.+")]
    [JsonPropertyName("applicationUri")]
    public string ApplicationUri { get; set; } = string.Empty;

    [Required]
    [Description("The application certificate to issue.")]
    [JsonPropertyName("certificate")]
    public CertificateSpec Certificate { get; set; } = new();

    [Required]
    [Description("cert-manager issuer that signs the certificate.")]
    [JsonPropertyName("issuerRef")]
    public IssuerRefSpec IssuerRef { get; set; } = new();

    [Required]
    [Description("CA certificates and CRL settings for the server's trust list and for checking the server certificate.")]
    [JsonPropertyName("trustList")]
    public TrustListSpec TrustList { get; set; } = new();

    [Required]
    [Description("Secret in the same namespace with the keys 'username' and 'password' of a user mapped to the SecurityAdmin role.")]
    [JsonPropertyName("credentialsSecretRef")]
    public LocalObjectReference CredentialsSecretRef { get; set; } = new();

    [Description("SHA-256 fingerprints of server certificates accepted before the server has a certificate from the issuer (bootstrap). Hex, with or without colons.")]
    [Items(maxItems: 16)]
    [ValidationRule("self.all(f, f.matches('^([0-9A-Fa-f]{2}:?){31}[0-9A-Fa-f]{2}$'))", message: "Fingerprints are SHA-256 hashes: 64 hex digits, optionally separated by colons.")]
    [JsonPropertyName("bootstrapFingerprints")]
    public IList<string> BootstrapFingerprints { get; set; } = [];

    [Description("Set to a new value, for example the current time, to renew the certificate now. The handled value is reported in status.renewRequest.")]
    [JsonPropertyName("renewRequest")]
    public string? RenewRequest { get; set; }

    [Description("Stops certificate management for this server. The current certificate stays on the device and expires on its own.")]
    [JsonPropertyName("disabled")]
    public bool Disabled { get; set; }
}

/// <summary>The certificate to issue.</summary>
[ValidationRule("!has(self.duration) || duration(self.duration) > duration('0s')", fieldPath: ".duration", message: "duration must be greater than zero.")]
[ValidationRule(
    "!has(self.renewBefore) || (duration(self.renewBefore) > duration('0s') && duration(self.renewBefore) < duration(has(self.duration) ? self.duration : '720h'))",
    fieldPath: ".renewBefore",
    message: "renewBefore must be greater than zero and shorter than the duration.")]
public sealed class CertificateSpec
{
    [Description("Certificate type.")]
    [EnumValues("RsaSha256", "NistP256", "NistP384")]
    [JsonPropertyName("type")]
    public string Type { get; set; } = "RsaSha256";

    [Required]
    [Description("Subject distinguished name, for example 'CN=Press 4, O=Example'.")]
    [Pattern("\\S")]
    [JsonPropertyName("subject")]
    public string Subject { get; set; } = string.Empty;

    [Description("DNS names the certificate must contain.")]
    [Items(maxItems: 32)]
    [JsonPropertyName("dnsNames")]
    public IList<string> DnsNames { get; set; } = [];

    [Description("IP addresses the certificate must contain.")]
    [Items(maxItems: 32)]
    [ValidationRule("self.all(a, isIP(a))", message: "ipAddresses must contain IPv4 or IPv6 addresses.")]
    [JsonPropertyName("ipAddresses")]
    public IList<string> IpAddresses { get; set; } = [];

    [Description("Lifetime of the certificate as a Go duration, for example 720h. Default: 720h.")]
    [Pattern("^([0-9]+h([0-9]+m)?([0-9]+s)?|[0-9]+m([0-9]+s)?|[0-9]+s)$")]
    [JsonPropertyName("duration")]
    public string? Duration { get; set; }

    [Description("How long before expiry the certificate is renewed, as a Go duration. Default: one third of the duration.")]
    [Pattern("^([0-9]+h([0-9]+m)?([0-9]+s)?|[0-9]+m([0-9]+s)?|[0-9]+s)$")]
    [JsonPropertyName("renewBefore")]
    public string? RenewBefore { get; set; }
}

/// <summary>Reference to a cert-manager issuer.</summary>
public sealed class IssuerRefSpec
{
    [Required]
    [Pattern("\\S")]
    [JsonPropertyName("name")]
    public string Name { get; set; } = string.Empty;

    [Description("Issuer, ClusterIssuer or the kind of an external issuer. Default: Issuer.")]
    [JsonPropertyName("kind")]
    public string Kind { get; set; } = "Issuer";

    [Description("API group of the issuer. Default: cert-manager.io.")]
    [JsonPropertyName("group")]
    public string Group { get; set; } = "cert-manager.io";
}

/// <summary>Trust list settings.</summary>
public sealed class TrustListSpec
{
    [Required]
    [Description("ConfigMap or Secret in the same namespace with the PEM encoded CA certificates of the issuer, for example a trust-manager Bundle.")]
    [JsonPropertyName("caBundleRef")]
    public KeyReference CaBundleRef { get; set; } = new();

    [Description("Optional ConfigMap or Secret with additional PEM encoded certificates the server trusts, for example clients.")]
    [JsonPropertyName("additionalCertificatesRef")]
    public KeyReference? AdditionalCertificatesRef { get; set; }

    [Description("HTTP URLs where the CAs publish their CRLs. Needed only for CAs that did not issue the operator's client certificate: for those, the URL is taken from the issued certificates.")]
    [Items(maxItems: 16)]
    [ValidationRule("self.all(u, u.startsWith('http://') || u.startsWith('https://'))", message: "crlDistributionPoints must be HTTP or HTTPS URLs.")]
    [JsonPropertyName("crlDistributionPoints")]
    public IList<string> CrlDistributionPoints { get; set; } = [];

    [Description("Fetch the CRLs of the CAs and push them. Disable only for issuers without CRL, such as the cert-manager CA issuer in tests. Default: true.")]
    [JsonPropertyName("crls")]
    public bool Crls { get; set; } = true;
}

/// <summary>A key in a ConfigMap or Secret.</summary>
public sealed class KeyReference
{
    [Description("ConfigMap or Secret. Default: ConfigMap.")]
    [EnumValues("ConfigMap", "Secret")]
    [JsonPropertyName("kind")]
    public string Kind { get; set; } = "ConfigMap";

    [Required]
    [Pattern("\\S")]
    [JsonPropertyName("name")]
    public string Name { get; set; } = string.Empty;

    [Description("Key in the ConfigMap or Secret. Default: ca.crt.")]
    [JsonPropertyName("key")]
    public string Key { get; set; } = "ca.crt";
}

/// <summary>Name of an object in the same namespace.</summary>
public sealed class LocalObjectReference
{
    [Required]
    [Pattern("\\S")]
    [JsonPropertyName("name")]
    public string Name { get; set; } = string.Empty;
}

/// <summary>Observed state of an OPC UA server.</summary>
public sealed class OpcUaServerStatus
{
    [JsonPropertyName("observedGeneration")]
    public long? ObservedGeneration { get; set; }

    [JsonPropertyName("conditions")]
    public IList<V1Condition> Conditions { get; set; } = [];

    [Description("The certificate the operator activated last.")]
    [JsonPropertyName("certificate")]
    public CertificateStatus? Certificate { get; set; }

    [Description("The trust list the operator applied last.")]
    [JsonPropertyName("trustList")]
    public TrustListStatus? TrustList { get; set; }

    [Description("Time of the next planned check.")]
    [JsonPropertyName("nextEvaluation")]
    public DateTime? NextEvaluation { get; set; }

    [Description("The spec.renewRequest value of the last manual renewal.")]
    [JsonPropertyName("renewRequest")]
    public string? RenewRequest { get; set; }

    [Description("Consecutive failed attempts, for the retry backoff.")]
    [JsonPropertyName("failures")]
    public int Failures { get; set; }
}

/// <summary>The active certificate.</summary>
public sealed class CertificateStatus
{
    [JsonPropertyName("serialNumber")]
    public string SerialNumber { get; set; } = string.Empty;

    [JsonPropertyName("fingerprint")]
    public string Fingerprint { get; set; } = string.Empty;

    [JsonPropertyName("issuer")]
    public string Issuer { get; set; } = string.Empty;

    [JsonPropertyName("notBefore")]
    public DateTime NotBefore { get; set; }

    [JsonPropertyName("notAfter")]
    public DateTime NotAfter { get; set; }

    [Description("Time of the ApplyChanges that activated the certificate.")]
    [JsonPropertyName("appliedAt")]
    public DateTime AppliedAt { get; set; }

    [Description("Hash of the certificate profile it was issued for; a change triggers a renewal.")]
    [JsonPropertyName("profileHash")]
    public string ProfileHash { get; set; } = string.Empty;
}

/// <summary>The applied trust list.</summary>
public sealed class TrustListStatus
{
    [Description("Hash of the applied trust list content.")]
    [JsonPropertyName("contentHash")]
    public string ContentHash { get; set; } = string.Empty;

    [JsonPropertyName("trustedCertificates")]
    public int TrustedCertificates { get; set; }

    [JsonPropertyName("crlNextUpdate")]
    public DateTime? CrlNextUpdate { get; set; }

    [Description("Issue time of the CRL with the earliest next update; limits the refresh margin for short-lived CRLs.")]
    [JsonPropertyName("crlThisUpdate")]
    public DateTime? CrlThisUpdate { get; set; }

    [JsonPropertyName("appliedAt")]
    public DateTime AppliedAt { get; set; }
}
