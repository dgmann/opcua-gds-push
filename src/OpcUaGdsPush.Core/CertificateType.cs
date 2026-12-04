namespace OpcUaGdsPush;

/// <summary>
/// Application certificate types supported by the core (OPC 10000-12, certificate types).
/// </summary>
public enum CertificateType
{
    /// <summary>RSA key (2048–4096 bit), signed with SHA-256 RSA (<c>RsaSha256ApplicationCertificateType</c>).</summary>
    RsaSha256,

    /// <summary>ECDSA key on the NIST P-256 curve (<c>EccNistP256ApplicationCertificateType</c>).</summary>
    NistP256,

    /// <summary>ECDSA key on the NIST P-384 curve (<c>EccNistP384ApplicationCertificateType</c>).</summary>
    NistP384,
}
