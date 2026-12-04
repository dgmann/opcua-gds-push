using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using OpcUaGdsPush.Internal;

namespace OpcUaGdsPush;

/// <summary>Rule an issued certificate violated.</summary>
public enum CertificateValidationRule
{
    /// <summary>The certificate's public key differs from the key in the CSR.</summary>
    PublicKeyMismatch,

    /// <summary>The URI subject alternative name does not equal the application URI.</summary>
    ApplicationUri,

    /// <summary>A requested DNS name is missing from the subject alternative names.</summary>
    DnsName,

    /// <summary>A requested IP address is missing from the subject alternative names.</summary>
    IpAddress,

    /// <summary>Required key usages are missing.</summary>
    KeyUsage,

    /// <summary>The extended key usages <c>serverAuth</c> and <c>clientAuth</c> are not both present.</summary>
    ExtendedKeyUsage,

    /// <summary>The subject distinguished name is empty.</summary>
    Subject,

    /// <summary>The certificate is a CA certificate.</summary>
    CertificateAuthority,

    /// <summary>The chain cannot be built to one of the trust anchors.</summary>
    Chain,

    /// <summary>The certificate is not yet valid or already expired.</summary>
    Validity,

    /// <summary>The certificate lives longer than requested.</summary>
    Lifetime,

    /// <summary>Key algorithm or key size do not match the certificate type.</summary>
    KeyType,

    /// <summary>The signature algorithm does not match the certificate type.</summary>
    SignatureAlgorithm,
}

/// <summary>A single rule violation.</summary>
/// <param name="Rule">Violated rule.</param>
/// <param name="Message">Human readable explanation.</param>
public sealed record CertificateValidationFailure(CertificateValidationRule Rule, string Message);

/// <summary>Result of <see cref="IssuedCertificateValidator.Validate"/>.</summary>
public sealed class CertificateValidationResult
{
    internal CertificateValidationResult(IReadOnlyList<CertificateValidationFailure> failures) => Failures = failures;

    /// <summary>All violations; empty when the certificate is valid.</summary>
    public IReadOnlyList<CertificateValidationFailure> Failures { get; }

    /// <summary>True when no rule was violated.</summary>
    public bool IsValid => Failures.Count == 0;
}

/// <summary>Input for <see cref="IssuedCertificateValidator.Validate"/>.</summary>
public sealed record IssuedCertificateCheck
{
    /// <summary>Certificate returned by the signer.</summary>
    public required X509Certificate2 Certificate { get; init; }

    /// <summary>Issuer chain returned by the signer.</summary>
    public IReadOnlyList<X509Certificate2> IssuerChain { get; init; } = [];

    /// <summary>The CSR the certificate was issued for, DER encoded.</summary>
    public required ReadOnlyMemory<byte> Csr { get; init; }

    /// <summary>The profile the certificate was requested for.</summary>
    public required CertificateProfile Profile { get; init; }

    /// <summary>CA certificates the server will trust; the chain must end in one of them.</summary>
    public required IReadOnlyList<X509Certificate2> TrustAnchors { get; init; }

    /// <summary>Point in time the validity is checked against.</summary>
    public required DateTimeOffset Now { get; init; }

    /// <summary>How much longer than <see cref="CertificateProfile.Lifetime"/> the certificate may live, for backdating by the issuer.</summary>
    public TimeSpan LifetimeTolerance { get; init; } = TimeSpan.FromHours(1);
}

/// <summary>
/// Checks an issued certificate against the OPC UA requirements and the requested profile
/// before it is pushed (see the issuer contract in docs/spec.md).
/// </summary>
public static class IssuedCertificateValidator
{
    private const string ServerAuthOid = "1.3.6.1.5.5.7.3.1";
    private const string ClientAuthOid = "1.3.6.1.5.5.7.3.2";
    private const string Sha256WithRsaOid = "1.2.840.113549.1.1.11";
    private const string EcdsaWithSha256Oid = "1.2.840.10045.4.3.2";
    private const string EcdsaWithSha384Oid = "1.2.840.10045.4.3.3";

    /// <summary>Validates the certificate and returns all violations.</summary>
    public static CertificateValidationResult Validate(IssuedCertificateCheck check)
    {
        ArgumentNullException.ThrowIfNull(check);
        var failures = new List<CertificateValidationFailure>();
        var certificate = check.Certificate;
        var profile = check.Profile;

        CheckPublicKey(check, failures);
        CheckSubjectAlternativeNames(certificate, profile, failures);
        CheckKeyUsages(certificate, profile.CertificateType, failures);
        CheckKeyAndSignature(certificate, profile.CertificateType, failures);

        if (string.IsNullOrWhiteSpace(certificate.SubjectName.Name))
        {
            failures.Add(new(CertificateValidationRule.Subject, "The subject distinguished name is empty."));
        }

        if (certificate.Extensions.OfType<X509BasicConstraintsExtension>().Any(e => e.CertificateAuthority))
        {
            failures.Add(new(CertificateValidationRule.CertificateAuthority, "The certificate is a CA certificate."));
        }

        var notBefore = new DateTimeOffset(certificate.NotBefore.ToUniversalTime());
        var notAfter = new DateTimeOffset(certificate.NotAfter.ToUniversalTime());
        if (check.Now < notBefore || check.Now > notAfter)
        {
            failures.Add(new(CertificateValidationRule.Validity, $"The certificate is valid from {notBefore:O} to {notAfter:O}, not at {check.Now:O}."));
        }

        if (notAfter - notBefore > profile.Lifetime + check.LifetimeTolerance)
        {
            failures.Add(new(CertificateValidationRule.Lifetime, $"The certificate lives {notAfter - notBefore}, requested were {profile.Lifetime}."));
        }

        CheckChain(check, failures);
        return new CertificateValidationResult(failures);
    }

    private static void CheckPublicKey(IssuedCertificateCheck check, List<CertificateValidationFailure> failures)
    {
        byte[] requested;
        try
        {
            requested = CertificateRequest
                .LoadSigningRequest(check.Csr.Span, HashAlgorithmName.SHA256, out _)
                .PublicKey.ExportSubjectPublicKeyInfo();
        }
        catch (CryptographicException ex)
        {
            failures.Add(new(CertificateValidationRule.PublicKeyMismatch, $"The CSR cannot be read: {ex.Message}"));
            return;
        }

        if (!requested.AsSpan().SequenceEqual(check.Certificate.PublicKey.ExportSubjectPublicKeyInfo()))
        {
            failures.Add(new(CertificateValidationRule.PublicKeyMismatch, "The certificate's public key differs from the key in the CSR."));
        }
    }

    private static void CheckSubjectAlternativeNames(
        X509Certificate2 certificate, CertificateProfile profile, List<CertificateValidationFailure> failures)
    {
        var uris = X509Asn1.GetSubjectAlternativeNameUris(certificate);
        if (!uris.Contains(profile.ApplicationUri, StringComparer.Ordinal))
        {
            failures.Add(new(
                CertificateValidationRule.ApplicationUri,
                $"The URI subject alternative names [{string.Join(", ", uris)}] do not contain '{profile.ApplicationUri}'."));
        }

        var san = certificate.Extensions.OfType<X509SubjectAlternativeNameExtension>().FirstOrDefault();
        var dnsNames = san?.EnumerateDnsNames().ToHashSet(StringComparer.OrdinalIgnoreCase) ?? [];
        foreach (var dnsName in profile.DnsNames.Where(n => !dnsNames.Contains(n)))
        {
            failures.Add(new(CertificateValidationRule.DnsName, $"The DNS name '{dnsName}' is missing."));
        }

        var ipAddresses = san?.EnumerateIPAddresses().ToHashSet() ?? [];
        foreach (var ipAddress in profile.IpAddresses.Where(a => !ipAddresses.Contains(a)))
        {
            failures.Add(new(CertificateValidationRule.IpAddress, $"The IP address '{ipAddress}' is missing."));
        }
    }

    private static void CheckKeyUsages(
        X509Certificate2 certificate, CertificateType type, List<CertificateValidationFailure> failures)
    {
        var required = X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.NonRepudiation;
        if (type == CertificateType.RsaSha256)
        {
            required |= X509KeyUsageFlags.KeyEncipherment | X509KeyUsageFlags.DataEncipherment;
        }

        var actual = certificate.Extensions.OfType<X509KeyUsageExtension>().FirstOrDefault()?.KeyUsages ?? X509KeyUsageFlags.None;
        if ((actual & required) != required)
        {
            failures.Add(new(CertificateValidationRule.KeyUsage, $"Key usages are '{actual}', required are '{required}'."));
        }

        var eku = certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>().FirstOrDefault();
        var oids = eku?.EnhancedKeyUsages.Cast<Oid>().Select(o => o.Value).ToHashSet(StringComparer.Ordinal) ?? [];
        if (!oids.Contains(ServerAuthOid) || !oids.Contains(ClientAuthOid))
        {
            failures.Add(new(CertificateValidationRule.ExtendedKeyUsage, "The extended key usages serverAuth and clientAuth are both required."));
        }
    }

    private static void CheckKeyAndSignature(
        X509Certificate2 certificate, CertificateType type, List<CertificateValidationFailure> failures)
    {
        var signatureAlgorithm = certificate.SignatureAlgorithm.Value;
        switch (type)
        {
            case CertificateType.RsaSha256:
                using (var rsa = certificate.GetRSAPublicKey())
                {
                    if (rsa is null || rsa.KeySize is < 2048 or > 4096)
                    {
                        failures.Add(new(CertificateValidationRule.KeyType, "An RSA key with 2048 to 4096 bit is required."));
                    }
                }

                RequireSignature(signatureAlgorithm, [Sha256WithRsaOid], "sha256WithRSAEncryption", failures);
                break;

            case CertificateType.NistP256:
                RequireCurve(certificate, ECCurve.NamedCurves.nistP256, "NIST P-256", failures);
                RequireSignature(signatureAlgorithm, [EcdsaWithSha256Oid, EcdsaWithSha384Oid], "ecdsa-with-SHA256 or ecdsa-with-SHA384", failures);
                break;

            case CertificateType.NistP384:
                RequireCurve(certificate, ECCurve.NamedCurves.nistP384, "NIST P-384", failures);
                RequireSignature(signatureAlgorithm, [EcdsaWithSha384Oid], "ecdsa-with-SHA384", failures);
                break;

            default:
                failures.Add(new(CertificateValidationRule.KeyType, $"Unsupported certificate type '{type}'."));
                break;
        }
    }

    private static void RequireCurve(
        X509Certificate2 certificate, ECCurve curve, string name, List<CertificateValidationFailure> failures)
    {
        using var ecdsa = certificate.GetECDsaPublicKey();
        var actual = ecdsa?.ExportParameters(false).Curve.Oid.Value;
        if (actual is null || actual != curve.Oid.Value)
        {
            failures.Add(new(CertificateValidationRule.KeyType, $"An ECDSA key on {name} is required."));
        }
    }

    private static void RequireSignature(
        string? actual, string[] allowed, string description, List<CertificateValidationFailure> failures)
    {
        if (actual is null || !allowed.Contains(actual, StringComparer.Ordinal))
        {
            failures.Add(new(CertificateValidationRule.SignatureAlgorithm, $"The signature algorithm '{actual}' is not {description}."));
        }
    }

    private static void CheckChain(IssuedCertificateCheck check, List<CertificateValidationFailure> failures)
    {
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.VerificationTime = check.Now.UtcDateTime;
        chain.ChainPolicy.CustomTrustStore.AddRange(check.TrustAnchors.ToArray());
        chain.ChainPolicy.ExtraStore.AddRange(check.IssuerChain.ToArray());

        if (!chain.Build(check.Certificate))
        {
            var status = string.Join(", ", chain.ChainStatus
                .Where(s => s.Status != X509ChainStatusFlags.NoError)
                .Select(s => s.Status.ToString()));
            failures.Add(new(CertificateValidationRule.Chain, $"The chain to a trust anchor cannot be built: {status}."));
        }
    }
}
