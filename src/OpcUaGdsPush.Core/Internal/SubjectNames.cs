using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace OpcUaGdsPush.Internal;

/// <summary>Formats subject names for the <c>subjectName</c> argument of CreateSigningRequest.</summary>
internal static class SubjectNames
{
    private static readonly Dictionary<string, string> ShortNames = new(StringComparer.Ordinal)
    {
        ["2.5.4.3"] = "CN",
        ["2.5.4.6"] = "C",
        ["2.5.4.7"] = "L",
        ["2.5.4.8"] = "ST",
        ["2.5.4.10"] = "O",
        ["2.5.4.11"] = "OU",
        ["0.9.2342.19200300.100.1.25"] = "DC",
    };

    /// <summary>
    /// Converts a distinguished name such as <c>CN=Press 4, O=Example</c> to the form OPC 10000-12 defines
    /// for CreateSigningRequest: name-value pairs separated by '/', for example <c>CN=Press 4/O=Example</c>.
    /// Servers built on other stacks reject the comma-separated form.
    /// </summary>
    /// <exception cref="ArgumentException">
    /// The name is not a distinguished name, has a multi-valued component, an attribute without a short
    /// name, or a value that cannot be written in this form.
    /// </exception>
    public static string ToOpcUaFormat(string distinguishedName)
    {
        X500DistinguishedName name;
        try
        {
            name = new X500DistinguishedName(distinguishedName);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            throw new ArgumentException($"'{distinguishedName}' is not a distinguished name.", nameof(distinguishedName), ex);
        }

        var parts = new List<string>();
        foreach (var component in name.EnumerateRelativeDistinguishedNames())
        {
            if (component.HasMultipleElements)
            {
                throw new ArgumentException($"'{distinguishedName}' has a multi-valued component, which OPC UA cannot express.", nameof(distinguishedName));
            }

            var oid = component.GetSingleElementType().Value ?? string.Empty;
            if (!ShortNames.TryGetValue(oid, out var shortName))
            {
                throw new ArgumentException(
                    $"'{distinguishedName}' contains the attribute {oid}; only CN, O, OU, L, ST, C and DC can be requested.",
                    nameof(distinguishedName));
            }

            var value = component.GetSingleElementValue() ?? string.Empty;
            if (value.Contains('=', StringComparison.Ordinal) || value.Contains('/', StringComparison.Ordinal))
            {
                throw new ArgumentException($"The {shortName} value '{value}' must not contain '=' or '/'.", nameof(distinguishedName));
            }

            parts.Add($"{shortName}={value}");
        }

        return string.Join('/', parts);
    }
}
