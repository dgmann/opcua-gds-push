namespace OpcUaGdsPush;

/// <summary>
/// Classifies failures so that consumers can map them to their own retry and status logic.
/// </summary>
public enum GdsPushErrorKind
{
    /// <summary>The server could not be reached or the secure channel could not be established.</summary>
    Unreachable,

    /// <summary>The user lacks the SecurityAdmin role or the channel is not encrypted.</summary>
    AccessDenied,

    /// <summary>The server certificate is neither issued by a trusted CA nor pinned.</summary>
    ServerUntrusted,

    /// <summary>Another session owns an open push transaction on the server. Retry later.</summary>
    TransactionPending,

    /// <summary>The signer rejected the signing request.</summary>
    SignerRejected,

    /// <summary>The signer did not return a certificate in time.</summary>
    SignerTimeout,

    /// <summary>The issued certificate violates the OPC UA requirements; nothing was pushed.</summary>
    ValidationFailed,

    /// <summary>The server rejected the certificate or failed to apply the changes.</summary>
    ApplyFailed,

    /// <summary>The trust list exceeds the size the server accepts.</summary>
    TrustListTooLarge,

    /// <summary>No valid CRL could be obtained for a CA in the trust list.</summary>
    CrlUnavailable,

    /// <summary>The server answered in a way the workflow does not expect.</summary>
    UnexpectedServerResponse,
}

/// <summary>
/// Raised by the core for failures that consumers are expected to handle.
/// </summary>
public sealed class GdsPushException : Exception
{
    /// <summary>Creates an exception of the given kind.</summary>
    public GdsPushException(GdsPushErrorKind kind, string message, Exception? innerException = null)
        : base(message, innerException)
    {
        Kind = kind;
    }

    /// <summary>Creates an exception of kind <see cref="GdsPushErrorKind.UnexpectedServerResponse"/>.</summary>
    public GdsPushException()
        : this(GdsPushErrorKind.UnexpectedServerResponse, "Unexpected failure.")
    {
    }

    /// <summary>Creates an exception of kind <see cref="GdsPushErrorKind.UnexpectedServerResponse"/>.</summary>
    public GdsPushException(string message)
        : this(GdsPushErrorKind.UnexpectedServerResponse, message)
    {
    }

    /// <summary>Creates an exception of kind <see cref="GdsPushErrorKind.UnexpectedServerResponse"/>.</summary>
    public GdsPushException(string message, Exception innerException)
        : this(GdsPushErrorKind.UnexpectedServerResponse, message, innerException)
    {
    }

    /// <summary>Classification of the failure.</summary>
    public GdsPushErrorKind Kind { get; }

    /// <summary>The violated rules when <see cref="Kind"/> is <see cref="GdsPushErrorKind.ValidationFailed"/>; otherwise empty.</summary>
    public IReadOnlyList<CertificateValidationFailure> ValidationFailures { get; init; } = [];
}
