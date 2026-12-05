using Microsoft.Extensions.Logging;

namespace OpcUaGdsPush.TestServer;

/// <summary>Settings of a <see cref="PushTestServer"/>.</summary>
public sealed record PushTestServerOptions
{
    /// <summary>Root directory of the server's PKI.</summary>
    public required string PkiRoot { get; init; }

    /// <summary>TCP port of the endpoint.</summary>
    public required int Port { get; init; }

    /// <summary>Password of the SecurityAdmin user <see cref="PushTestServer.AdminUserName"/>.</summary>
    public required string AdminPassword { get; init; }

    /// <summary>Host name in the endpoint URL; clients must reach the server under this name.</summary>
    public string HostName { get; init; } = "localhost";

    /// <summary>Receives the stack's log output.</summary>
    public ILoggerProvider? LoggerProvider { get; init; }

    /// <summary>DER certificates the server trusts before the first push, for example the operator's CA.</summary>
    public IEnumerable<byte[]>? TrustedCertificates { get; init; }

    /// <summary>DER CRLs of the trusted CAs.</summary>
    public IEnumerable<byte[]>? TrustedCrls { get; init; }
}
