using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace OpcUaGdsPush;

/// <summary>
/// A parsed X.509 CRL with the fields needed to decide whether it can be pushed.
/// </summary>
public sealed class CertificateRevocationList
{
    private readonly ReadOnlyMemory<byte> _tbs;
    private readonly string _signatureAlgorithm;
    private readonly byte[] _signature;

    private CertificateRevocationList(
        ReadOnlyMemory<byte> rawData,
        ReadOnlyMemory<byte> tbs,
        X500DistinguishedName issuer,
        DateTimeOffset thisUpdate,
        DateTimeOffset? nextUpdate,
        string signatureAlgorithm,
        byte[] signature)
    {
        RawData = rawData;
        _tbs = tbs;
        Issuer = issuer;
        ThisUpdate = thisUpdate;
        NextUpdate = nextUpdate;
        _signatureAlgorithm = signatureAlgorithm;
        _signature = signature;
    }

    /// <summary>DER encoding of the CRL.</summary>
    public ReadOnlyMemory<byte> RawData { get; }

    /// <summary>Issuer name.</summary>
    public X500DistinguishedName Issuer { get; }

    /// <summary>Time the CRL was issued.</summary>
    public DateTimeOffset ThisUpdate { get; }

    /// <summary>Time by which the next CRL will be issued; null if the CRL does not say.</summary>
    public DateTimeOffset? NextUpdate { get; }

    /// <summary>The largest share of a CRL's validity period that is used as refresh margin.</summary>
    internal const double MaxRefreshShare = 0.2;

    /// <summary>
    /// When a CRL valid from <paramref name="thisUpdate"/> to <paramref name="nextUpdate"/> should be
    /// replaced: <paramref name="margin"/> before its next update, but never more than a fifth of its
    /// validity period. Without the cap, a CRL that lives shorter than the margin would be due as soon
    /// as it is issued. Without <paramref name="thisUpdate"/> the full margin applies.
    /// </summary>
    internal static DateTimeOffset RefreshAt(DateTimeOffset? thisUpdate, DateTimeOffset nextUpdate, TimeSpan margin)
    {
        if (thisUpdate is { } issued && nextUpdate > issued)
        {
            var share = (nextUpdate - issued) * MaxRefreshShare;
            if (share < margin)
            {
                margin = share;
            }
        }

        return nextUpdate - margin;
    }

    /// <summary>Parses a DER encoded CRL.</summary>
    /// <exception cref="CryptographicException">The data is not a valid CRL.</exception>
    public static CertificateRevocationList Parse(ReadOnlyMemory<byte> der)
    {
        try
        {
            // CertificateList ::= SEQUENCE { tbsCertList, signatureAlgorithm, signatureValue BIT STRING }
            var outer = new AsnReader(der, AsnEncodingRules.DER);
            var certList = outer.ReadSequence();
            outer.ThrowIfNotEmpty();

            var tbsEncoded = certList.PeekEncodedValue();
            var tbs = certList.ReadSequence();

            // TBSCertList ::= SEQUENCE { version OPTIONAL, signature, issuer, thisUpdate, nextUpdate OPTIONAL, ... }
            if (tbs.PeekTag().HasSameClassAndValue(Asn1Tag.Integer))
            {
                tbs.ReadInteger();
            }

            tbs.ReadSequence();
            var issuer = new X500DistinguishedName(tbs.ReadEncodedValue().Span);
            var thisUpdate = ReadTime(tbs);
            DateTimeOffset? nextUpdate = null;
            if (tbs.HasData && IsTime(tbs.PeekTag()))
            {
                nextUpdate = ReadTime(tbs);
            }

            var algorithm = certList.ReadSequence().ReadObjectIdentifier();
            var signature = certList.ReadBitString(out _);
            certList.ThrowIfNotEmpty();

            return new CertificateRevocationList(der.ToArray(), tbsEncoded.ToArray(), issuer, thisUpdate, nextUpdate, algorithm, signature);
        }
        catch (AsnContentException ex)
        {
            throw new CryptographicException("The data is not a valid CRL.", ex);
        }
    }

    /// <summary>True when the CRL names the certificate as issuer and carries its valid signature.</summary>
    public bool IsIssuedBy(X509Certificate2 issuer)
    {
        ArgumentNullException.ThrowIfNull(issuer);
        if (!issuer.SubjectName.RawData.AsSpan().SequenceEqual(Issuer.RawData))
        {
            return false;
        }

        var hash = _signatureAlgorithm switch
        {
            "1.2.840.113549.1.1.11" or "1.2.840.10045.4.3.2" => HashAlgorithmName.SHA256,
            "1.2.840.113549.1.1.12" or "1.2.840.10045.4.3.3" => HashAlgorithmName.SHA384,
            "1.2.840.113549.1.1.13" or "1.2.840.10045.4.3.4" => HashAlgorithmName.SHA512,
            _ => default,
        };
        if (hash == default)
        {
            return false;
        }

        using (var rsa = issuer.GetRSAPublicKey())
        {
            if (rsa is not null)
            {
                return _signatureAlgorithm.StartsWith("1.2.840.113549.", StringComparison.Ordinal)
                    && rsa.VerifyData(_tbs.Span, _signature, hash, RSASignaturePadding.Pkcs1);
            }
        }

        using var ecdsa = issuer.GetECDsaPublicKey();
        return ecdsa is not null
            && _signatureAlgorithm.StartsWith("1.2.840.10045.", StringComparison.Ordinal)
            && ecdsa.VerifyData(_tbs.Span, _signature, hash, DSASignatureFormat.Rfc3279DerSequence);
    }

    private static bool IsTime(Asn1Tag tag) =>
        tag.HasSameClassAndValue(new Asn1Tag(UniversalTagNumber.UtcTime))
        || tag.HasSameClassAndValue(new Asn1Tag(UniversalTagNumber.GeneralizedTime));

    private static DateTimeOffset ReadTime(AsnReader reader) =>
        reader.PeekTag().HasSameClassAndValue(new Asn1Tag(UniversalTagNumber.UtcTime))
            ? reader.ReadUtcTime()
            : reader.ReadGeneralizedTime();
}
