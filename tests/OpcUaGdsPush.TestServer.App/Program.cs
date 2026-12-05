using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using OpcUaGdsPush.TestServer;

// Configuration through environment variables:
//   OPCUA_HOST_NAME              host name in the endpoint URL (default: the machine name)
//   OPCUA_PORT                   TCP port (default 4840)
//   OPCUA_ADMIN_PASSWORD         password of the SecurityAdmin user "admin" (required)
//   OPCUA_PKI_ROOT               PKI directory (default /pki)
//   OPCUA_TRUSTED_CERTIFICATE_URLS, OPCUA_TRUSTED_CRL_URLS
//                                space separated URLs of DER certificates and CRLs the device trusts
//                                before the first push, for example the operator's CA and its CRL
var hostName = Setting("OPCUA_HOST_NAME") ?? Environment.MachineName;
var port = int.Parse(Setting("OPCUA_PORT") ?? "4840", CultureInfo.InvariantCulture);
var password = Setting("OPCUA_ADMIN_PASSWORD") ?? throw new InvalidOperationException("OPCUA_ADMIN_PASSWORD is required.");
var pkiRoot = Setting("OPCUA_PKI_ROOT") ?? "/pki";

using var stop = new CancellationTokenSource();
using var sigterm = PosixSignalRegistration.Create(PosixSignal.SIGTERM, context =>
{
    context.Cancel = true;
    stop.Cancel();
});
Console.CancelKeyPress += (_, e) =>
{
    e.Cancel = true;
    stop.Cancel();
};

using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(10) };
var certificates = await DownloadAllAsync(http, Setting("OPCUA_TRUSTED_CERTIFICATE_URLS"), stop.Token);
var crls = await DownloadAllAsync(http, Setting("OPCUA_TRUSTED_CRL_URLS"), stop.Token);

await using var server = await PushTestServer.StartAsync(
    new PushTestServerOptions
    {
        PkiRoot = pkiRoot,
        Port = port,
        AdminPassword = password,
        HostName = hostName,
        TrustedCertificates = certificates,
        TrustedCrls = crls,
    },
    stop.Token);

Console.WriteLine($"Listening on {server.EndpointUrl}");
foreach (var file in Directory.GetFiles(Path.Combine(pkiRoot, "certs"), "*.der").Order(StringComparer.Ordinal))
{
    // The end-to-end tests read these lines to pin the bootstrap certificates.
    Console.WriteLine($"BOOTSTRAP_FINGERPRINT {Convert.ToHexString(SHA256.HashData(await File.ReadAllBytesAsync(file, stop.Token)))}");
}

try
{
    await Task.Delay(Timeout.Infinite, stop.Token);
}
catch (OperationCanceledException)
{
    Console.WriteLine("Stopping.");
}

static string? Setting(string name) => Environment.GetEnvironmentVariable(name) is { Length: > 0 } value ? value : null;

static async Task<List<byte[]>> DownloadAllAsync(HttpClient http, string? urls, CancellationToken cancellationToken)
{
    var result = new List<byte[]>();
    foreach (var url in (urls ?? string.Empty).Split(' ', StringSplitOptions.RemoveEmptyEntries))
    {
        // The issuer may start after the device; retry for a while.
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                result.Add(await http.GetByteArrayAsync(new Uri(url), cancellationToken));
                Console.WriteLine($"Trusting {url}");
                break;
            }
            catch (HttpRequestException ex) when (attempt < 60)
            {
                Console.WriteLine($"Waiting for {url}: {ex.Message}");
                await Task.Delay(TimeSpan.FromSeconds(5), cancellationToken);
            }
        }
    }

    return result;
}
