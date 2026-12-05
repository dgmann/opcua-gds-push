using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using OpcUaGdsPush.Operator.Entities;

namespace OpcUaGdsPush.Operator.Reconciliation;

/// <summary>Turns the resource spec into core types.</summary>
internal static partial class SpecConversion
{
    public static readonly TimeSpan DefaultDuration = TimeSpan.FromHours(720);

    /// <summary>Parses a Go duration limited to hours, minutes and seconds, for example <c>720h</c> or <c>1h30m</c>.</summary>
    public static TimeSpan ParseDuration(string value)
    {
        var match = DurationRegex().Match(value);
        if (!match.Success || value.Length == 0)
        {
            throw new InvalidConfigurationException($"'{value}' is not a duration such as 720h or 1h30m.");
        }

        static long Part(Group group) => group.Success ? long.Parse(group.Value, CultureInfo.InvariantCulture) : 0;
        return TimeSpan.FromHours(Part(match.Groups["h"])) + TimeSpan.FromMinutes(Part(match.Groups["m"])) + TimeSpan.FromSeconds(Part(match.Groups["s"]));
    }

    public static CertificateProfile ToProfile(OpcUaServerSpec spec)
    {
        if (!Enum.TryParse<CertificateType>(spec.Certificate.Type, ignoreCase: false, out var type))
        {
            throw new InvalidConfigurationException($"Unknown certificate type '{spec.Certificate.Type}'.");
        }

        var ips = new List<IPAddress>();
        foreach (var ip in spec.Certificate.IpAddresses)
        {
            ips.Add(IPAddress.TryParse(ip, out var address)
                ? address
                : throw new InvalidConfigurationException($"'{ip}' is not an IP address."));
        }

        return new CertificateProfile
        {
            CertificateType = type,
            ApplicationUri = spec.ApplicationUri,
            Subject = spec.Certificate.Subject,
            DnsNames = [.. spec.Certificate.DnsNames],
            IpAddresses = ips,
            Lifetime = Duration(spec),
        };
    }

    public static TimeSpan Duration(OpcUaServerSpec spec) =>
        string.IsNullOrEmpty(spec.Certificate.Duration) ? DefaultDuration : ParseDuration(spec.Certificate.Duration);

    /// <summary>Renewal point as fraction of the lifetime, from <c>renewBefore</c>; default two thirds.</summary>
    public static double RenewAfterFraction(OpcUaServerSpec spec)
    {
        if (string.IsNullOrEmpty(spec.Certificate.RenewBefore))
        {
            return 2.0 / 3.0;
        }

        var duration = Duration(spec);
        var renewBefore = ParseDuration(spec.Certificate.RenewBefore);
        if (renewBefore <= TimeSpan.Zero || renewBefore >= duration)
        {
            throw new InvalidConfigurationException("renewBefore must be greater than zero and shorter than the duration.");
        }

        return (duration - renewBefore) / duration;
    }

    /// <summary>Hash of everything that determines the issued certificate; a change triggers a renewal.</summary>
    public static string ProfileHash(OpcUaServerSpec spec)
    {
        var parts = new[]
        {
            spec.Certificate.Type,
            spec.ApplicationUri,
            spec.Certificate.Subject,
            string.Join(',', spec.Certificate.DnsNames.Order(StringComparer.Ordinal)),
            string.Join(',', spec.Certificate.IpAddresses.Order(StringComparer.Ordinal)),
            Duration(spec).ToString("c", CultureInfo.InvariantCulture),
            spec.IssuerRef.Group,
            spec.IssuerRef.Kind,
            spec.IssuerRef.Name,
        };
        return Hash(string.Join('\n', parts));
    }

    /// <summary>Order-independent hash of the trust list content.</summary>
    public static string TrustListHash(TrustListContent content)
    {
        static string List(IEnumerable<ReadOnlyMemory<byte>> entries) =>
            string.Join(',', entries.Select(e => Convert.ToHexString(SHA256.HashData(e.Span))).Order(StringComparer.Ordinal));

        return Hash(string.Join('\n', List(content.TrustedCertificates), List(content.TrustedCrls), List(content.IssuerCertificates), List(content.IssuerCrls)));
    }

    public static List<X509Certificate2> ParsePemCertificates(byte[] pem, string source)
    {
        var collection = new X509Certificate2Collection();
        try
        {
            collection.ImportFromPem(Encoding.ASCII.GetString(pem));
        }
        catch (CryptographicException ex)
        {
            throw new InvalidConfigurationException($"{source} does not contain PEM certificates: {ex.Message}");
        }

        if (collection.Count == 0)
        {
            throw new InvalidConfigurationException($"{source} contains no certificate.");
        }

        return [.. collection];
    }

    private static string Hash(string value) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(value)))[..32];

    [GeneratedRegex("^(?:(?<h>[0-9]+)h)?(?:(?<m>[0-9]+)m)?(?:(?<s>[0-9]+)s)?$", RegexOptions.CultureInvariant)]
    private static partial Regex DurationRegex();
}
