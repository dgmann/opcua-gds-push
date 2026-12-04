using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Opc.Ua;

namespace OpcUaGdsPush.Internal;

/// <summary>Maps <see cref="CertificateType"/> to the OPC UA certificate type NodeIds.</summary>
internal static class CertificateTypes
{
    public static NodeId ToNodeId(CertificateType type) => type switch
    {
        CertificateType.RsaSha256 => ObjectTypeIds.RsaSha256ApplicationCertificateType,
        CertificateType.NistP256 => ObjectTypeIds.EccNistP256ApplicationCertificateType,
        CertificateType.NistP384 => ObjectTypeIds.EccNistP384ApplicationCertificateType,
        _ => throw new ArgumentOutOfRangeException(nameof(type), type, "Unknown certificate type."),
    };

    public static CertificateType? FromNodeId(NodeId nodeId)
    {
        if (nodeId == ObjectTypeIds.RsaSha256ApplicationCertificateType)
        {
            return CertificateType.RsaSha256;
        }

        if (nodeId == ObjectTypeIds.EccNistP256ApplicationCertificateType)
        {
            return CertificateType.NistP256;
        }

        return nodeId == ObjectTypeIds.EccNistP384ApplicationCertificateType ? CertificateType.NistP384 : null;
    }

    public static CertificateType FromKey(X509Certificate2 certificate)
    {
        using var ecdsa = certificate.GetECDsaPublicKey();
        if (ecdsa is null)
        {
            return CertificateType.RsaSha256;
        }

        return ecdsa.KeySize == 384 ? CertificateType.NistP384 : CertificateType.NistP256;
    }
}

/// <summary>Converts between <see cref="TrustListContent"/> and the stack's <see cref="TrustListDataType"/>.</summary>
internal static class TrustLists
{
    public static TrustListContent FromStack(TrustListDataType trustList) => new(
        Items(trustList.TrustedCertificates),
        Items(trustList.TrustedCrls),
        Items(trustList.IssuerCertificates),
        Items(trustList.IssuerCrls));

    public static TrustListDataType ToStack(TrustListContent content) => new()
    {
        SpecifiedLists = (uint)TrustListMasks.All,
        TrustedCertificates = ToByteStrings(content.TrustedCertificates),
        TrustedCrls = ToByteStrings(content.TrustedCrls),
        IssuerCertificates = ToByteStrings(content.IssuerCertificates),
        IssuerCrls = ToByteStrings(content.IssuerCrls),
    };

    private static List<ReadOnlyMemory<byte>> Items(ArrayOf<ByteString> values) =>
        (values.ToArray() ?? []).Select(v => (ReadOnlyMemory<byte>)v.ToArray()).ToList();

    private static ByteString[] ToByteStrings(IReadOnlyList<ReadOnlyMemory<byte>> values) =>
        values.Select(v => ByteString.From(v.Span)).ToArray();
}

/// <summary>Translates stack exceptions into <see cref="GdsPushException"/>.</summary>
internal static class StackErrors
{
    public static async ValueTask RunAsync(
        Func<Task> action, string operation, GdsPushErrorKind fallback = GdsPushErrorKind.UnexpectedServerResponse)
    {
        try
        {
            await action().ConfigureAwait(false);
        }
        catch (Exception ex) when (Translate(ex, operation, fallback) is { } translated)
        {
            throw translated;
        }
    }

    public static async ValueTask<T> RunAsync<T>(
        Func<Task<T>> action, string operation, GdsPushErrorKind fallback = GdsPushErrorKind.UnexpectedServerResponse)
    {
        try
        {
            return await action().ConfigureAwait(false);
        }
        catch (Exception ex) when (Translate(ex, operation, fallback) is { } translated)
        {
            throw translated;
        }
    }

    internal static GdsPushException? Translate(Exception exception, string operation, GdsPushErrorKind fallback)
    {
        switch (exception)
        {
            case GdsPushException or OperationCanceledException:
                return null;
            case ServiceResultException sre:
                var kind = Classify(sre.StatusCode, fallback);
                return new GdsPushException(kind, $"Failed to {operation}: {sre.Message} ({sre.StatusCode}).", sre);
            case SocketException or IOException or TimeoutException:
                return new GdsPushException(GdsPushErrorKind.Unreachable, $"Failed to {operation}: {exception.Message}", exception);
            case CryptographicException:
                return new GdsPushException(fallback, $"Failed to {operation}: {exception.Message}", exception);
            default:
                return null;
        }
    }

    private static GdsPushErrorKind Classify(StatusCode status, GdsPushErrorKind fallback)
    {
        var code = status.Code;
        if (code == StatusCodes.BadTransactionPending)
        {
            return GdsPushErrorKind.TransactionPending;
        }

        if (code == StatusCodes.BadEncodingLimitsExceeded)
        {
            return GdsPushErrorKind.TrustListTooLarge;
        }

        if (code == StatusCodes.BadCertificateUntrusted
            || code == StatusCodes.BadCertificateChainIncomplete && fallback != GdsPushErrorKind.ApplyFailed
            || code == StatusCodes.BadCertificateRevoked && fallback != GdsPushErrorKind.ApplyFailed
            || code == StatusCodes.BadCertificateIssuerRevoked && fallback != GdsPushErrorKind.ApplyFailed
            || code == StatusCodes.BadSecurityChecksFailed)
        {
            return GdsPushErrorKind.ServerUntrusted;
        }

        if (code == StatusCodes.BadUserAccessDenied
            || code == StatusCodes.BadIdentityTokenRejected
            || code == StatusCodes.BadIdentityTokenInvalid
            || code == StatusCodes.BadSecurityModeInsufficient
            || code == StatusCodes.BadSecurityPolicyRejected)
        {
            return GdsPushErrorKind.AccessDenied;
        }

        if (code == StatusCodes.BadNotConnected
            || code == StatusCodes.BadNoCommunication
            || code == StatusCodes.BadTimeout
            || code == StatusCodes.BadRequestTimeout
            || code == StatusCodes.BadServerHalted
            || code == StatusCodes.BadSecureChannelClosed
            || code == StatusCodes.BadConnectionClosed
            || code == StatusCodes.BadConnectionRejected
            || code == StatusCodes.BadSessionClosed
            || code == StatusCodes.BadSessionIdInvalid
            || code == StatusCodes.BadTcpEndpointUrlInvalid
            || code == StatusCodes.BadServerNotConnected)
        {
            return GdsPushErrorKind.Unreachable;
        }

        return fallback;
    }
}

/// <summary>
/// Private PKI directory of one session. Holds the client key while the session is open and is deleted afterwards.
/// </summary>
internal sealed class ClientPki : IDisposable
{
    private ClientPki(string root)
    {
        Root = root;
    }

    public string Root { get; }

    public string OwnStore => Path.Combine(Root, "own");

    public string RejectedStore => Path.Combine(Root, "rejected");

    public static ClientPki Create(string? workingDirectory)
    {
        var parent = workingDirectory ?? Path.Combine(Path.GetTempPath(), "opcua-gds-push");
        Directory.CreateDirectory(parent);
        var root = Path.Combine(parent, Guid.NewGuid().ToString("N"));
        if (OperatingSystem.IsWindows())
        {
            Directory.CreateDirectory(root);
        }
        else
        {
            Directory.CreateDirectory(root, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }

        return new ClientPki(root);
    }

    public void Dispose()
    {
        try
        {
            Directory.Delete(Root, recursive: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Best effort; the directory is private to the process user.
        }
    }
}
