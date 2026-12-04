using System.Formats.Asn1;
using System.Security.Cryptography.X509Certificates;

namespace OpcUaGdsPush.Internal;

/// <summary>
/// Reads X.509 fields that System.Security.Cryptography does not expose.
/// </summary>
internal static class X509Asn1
{
    private const string SubjectAlternativeNameOid = "2.5.29.17";
    private const string CrlDistributionPointsOid = "2.5.29.31";

    // GeneralName ::= CHOICE { ... uniformResourceIdentifier [6] IA5String ... }
    private static readonly Asn1Tag UriTag = new(TagClass.ContextSpecific, 6);

    /// <summary>Returns the URI entries of the subject alternative name extension.</summary>
    public static IReadOnlyList<string> GetSubjectAlternativeNameUris(X509Certificate2 certificate)
    {
        var extension = certificate.Extensions[SubjectAlternativeNameOid];
        if (extension is null)
        {
            return [];
        }

        var reader = new AsnReader(extension.RawData, AsnEncodingRules.DER);
        return ReadUris(reader.ReadSequence());
    }

    /// <summary>Returns the full-name URIs of all distribution points in the CRL distribution points extension.</summary>
    public static IReadOnlyList<string> GetCrlDistributionPointUris(X509Certificate2 certificate)
    {
        var extension = certificate.Extensions[CrlDistributionPointsOid];
        if (extension is null)
        {
            return [];
        }

        // CRLDistributionPoints ::= SEQUENCE OF DistributionPoint
        // DistributionPoint ::= SEQUENCE { distributionPoint [0] DistributionPointName OPTIONAL, ... }
        // DistributionPointName ::= CHOICE { fullName [0] GeneralNames, ... }
        var uris = new List<string>();
        var points = new AsnReader(extension.RawData, AsnEncodingRules.DER).ReadSequence();
        while (points.HasData)
        {
            var point = points.ReadSequence();
            if (!point.HasData || !point.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0)))
            {
                continue;
            }

            var name = point.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true));
            if (name.HasData && name.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0)))
            {
                uris.AddRange(ReadUris(name.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true))));
            }
        }

        return uris;
    }

    private static List<string> ReadUris(AsnReader generalNames)
    {
        var uris = new List<string>();
        while (generalNames.HasData)
        {
            var tag = generalNames.PeekTag();
            if (tag.HasSameClassAndValue(UriTag))
            {
                uris.Add(generalNames.ReadCharacterString(UniversalTagNumber.IA5String, UriTag));
            }
            else
            {
                generalNames.ReadEncodedValue();
            }
        }

        return uris;
    }
}
