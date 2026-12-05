using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using k8s;
using k8s.Models;
using OpcUaGdsPush.Operator.Entities;
using Xunit;

namespace OpcUaGdsPush.Operator.E2ETests;

/// <summary>
/// Drives the installed operator through the life cycle of one OPC UA server: first issuance through
/// cert-manager and OpenBao, metrics, a changed trust list source, manual renewal, a failover of the
/// leader, a refused certificate, a rejected request, automatic renewal, disabling and deletion. The life
/// cycle runs against two devices: the .NET test server and node-opcua, which shares no code with the
/// operator's OPC UA stack. ECC certificates are tested with node-opcua. Requires a cluster prepared by <c>tests/e2e/setup.sh</c>
/// and <c>OPCUA_GDS_PUSH_E2E=1</c>; the kubeconfig is taken from the default location.
/// </summary>
public sealed class OperatorE2ETests : IDisposable
{
    private const string Namespace = "e2e";
    private const string OperatorNamespace = "opcua-gds-push";
    private const string ServerLabel = "opcuagdspush.dgmann.github.io/server";

    private readonly string _name = "e2e-" + Guid.NewGuid().ToString("N")[..8];
    private k8s.Kubernetes? _client;
    private GenericClient? _serverClient;

    // Created on first use, so that a skipped test needs no kubeconfig.
    private k8s.Kubernetes _kubernetes => _client ??= new k8s.Kubernetes(KubernetesClientConfiguration.BuildDefaultConfig());

    private GenericClient _servers => _serverClient ??= new GenericClient(_kubernetes, V1Alpha1OpcUaServer.Group, "v1alpha1", "opcuaservers", disposeClient: false);

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static bool Enabled => Environment.GetEnvironmentVariable("OPCUA_GDS_PUSH_E2E") == "1";

    /// <summary>The devices: our test server on the operator's OPC UA stack, and node-opcua.</summary>
    private static readonly Dictionary<string, Device> Devices = new()
    {
        ["dotnet"] = new(
            "opcua-test-server",
            "opc.tcp://opcua-test-server.e2e.svc:4840/PushTestServer",
            "urn:localhost:opcua-gds-push:test-server",
            "CN=OpcUaGdsPush Test Server, O=opcua-gds-push, DC=localhost"),
        ["node-opcua"] = new(
            "opcua-node-server",
            "opc.tcp://opcua-node-server.e2e.svc:4840",
            "urn:opcua-node-server.e2e.svc:opcua-gds-push:node-opcua",
            "CN=OpcUaGdsPush node-opcua, O=opcua-gds-push"),
    };

    public static TheoryData<string> DeviceNames => [.. Devices.Keys];

    [Theory]
    [MemberData(nameof(DeviceNames))]
    public async Task OperatorManagesTheLifeCycleOfAServer(string deviceName)
    {
        Assert.SkipUnless(Enabled, "Set OPCUA_GDS_PUSH_E2E=1 and run against a cluster prepared by tests/e2e/setup.sh.");
        var device = Devices[deviceName];

        Log("First issuance");
        await ApplyAdditionalCertificatesAsync(SelfSigned("Client A"));
        await _servers.CreateNamespacedAsync(await NewServerAsync(device), Namespace, Ct);
        var server = await WaitForAsync(s => Condition(s, "Ready") == "True", TimeSpan.FromMinutes(3));
        var issued = server.Status.Certificate!;
        Assert.Equal("CN=OpcUaGdsPush E2E Root CA, O=opcua-gds-push", issued.Issuer);
        Assert.InRange(issued.NotAfter - issued.NotBefore, TimeSpan.FromHours(720), TimeSpan.FromHours(720) + TimeSpan.FromMinutes(1));
        Assert.Equal(2, server.Status.TrustList?.TrustedCertificates);
        Assert.NotNull(server.Status.TrustList?.CrlNextUpdate);
        Assert.Contains(await EventReasonsAsync(), r => r == "CertificateIssued");

        Log("Metrics");
        var metrics = await MetricsAsync();
        Assert.Contains($"opcua_gds_push_server_ready{{", metrics, StringComparison.Ordinal);
        Assert.Contains(MetricLine(metrics, "opcua_gds_push_server_ready"), l => l.EndsWith(" 1", StringComparison.Ordinal));
        Assert.NotEmpty(MetricLine(metrics, "opcua_gds_push_certificate_expiry"));

        Log("Changed ConfigMap: the trust list is pushed again without a change of the resource");
        await ApplyAdditionalCertificatesAsync(SelfSigned("Client A"), SelfSigned("Client B"));
        server = await WaitForAsync(s => s.Status.TrustList?.TrustedCertificates == 3, TimeSpan.FromMinutes(3));
        Assert.Equal(issued.Fingerprint, server.Status.Certificate!.Fingerprint);

        Log("Manual renewal");
        await PatchAsync(new { spec = new { renewRequest = DateTimeOffset.UtcNow.ToString("O") } });
        server = await WaitForAsync(s => s.Status.Certificate?.Fingerprint != issued.Fingerprint && Condition(s, "Ready") == "True", TimeSpan.FromMinutes(3));
        var renewed = server.Status.Certificate!;

        // The failover does not depend on the device; it runs once to save time.
        if (deviceName == "dotnet")
        {
            Log("Leader failover: the other replica takes over");
            await DeleteLeaderAsync();
            await PatchAsync(new { spec = new { renewRequest = "after-failover" } });
            server = await WaitForAsync(s => s.Status.RenewRequest == "after-failover" && Condition(s, "Ready") == "True", TimeSpan.FromMinutes(4));
            Assert.NotEqual(renewed.Fingerprint, server.Status.Certificate!.Fingerprint);
            renewed = server.Status.Certificate!;
        }

        Log("Issuer without clientAuth: the certificate is refused and the device keeps its certificate");
        await PatchAsync(new { spec = new { issuerRef = new { name = "openbao-no-client-auth" } } });
        server = await WaitForAsync(s => Reason(s, "CertificateIssued") == nameof(GdsPushErrorKind.ValidationFailed), TimeSpan.FromMinutes(3));
        Assert.Equal("False", Condition(server, "Ready"));
        Assert.Equal(renewed.Fingerprint, server.Status.Certificate!.Fingerprint);
        Assert.Contains(await EventReasonsAsync(), r => r == nameof(GdsPushErrorKind.ValidationFailed));

        Log("Issuer that rejects the ApplicationUri");
        await PatchAsync(new { spec = new { issuerRef = new { name = "openbao-strict" } } });
        server = await WaitForAsync(s => Reason(s, "CertificateIssued") == nameof(GdsPushErrorKind.SignerRejected), TimeSpan.FromMinutes(5));
        Assert.Equal(renewed.Fingerprint, server.Status.Certificate!.Fingerprint);

        Log("Short lifetime: renewed automatically");
        await PatchAsync(new { spec = new { issuerRef = new { name = "openbao-opcua" }, certificate = new { duration = "1h", renewBefore = "58m" } } });
        server = await WaitForAsync(s => Condition(s, "Ready") == "True" && s.Status.Certificate!.Fingerprint != renewed.Fingerprint, TimeSpan.FromMinutes(3));
        var shortLived = server.Status.Certificate!;
        Assert.InRange(shortLived.NotAfter - shortLived.NotBefore, TimeSpan.FromHours(1), TimeSpan.FromHours(1) + TimeSpan.FromMinutes(1));
        server = await WaitForAsync(s => s.Status.Certificate!.Fingerprint != shortLived.Fingerprint, TimeSpan.FromMinutes(6));
        Assert.Equal("True", Condition(server, "Ready"));

        Log("Disabled");
        await PatchAsync(new { spec = new { disabled = true } });
        server = await WaitForAsync(s => Reason(s, "Ready") == "Disabled", TimeSpan.FromMinutes(2));
        Assert.DoesNotContain(MetricLine(await MetricsAsync(), "opcua_gds_push_server_ready"), l => l.Contains(_name, StringComparison.Ordinal));

        Log("Deleted: the CertificateRequests are garbage-collected with the resource");
        Assert.NotEmpty(await CertificateRequestsAsync());
        await _servers.DeleteNamespacedAsync<V1Status>(Namespace, _name, Ct);
        await PollAsync(async () => (await CertificateRequestsAsync()).Count == 0, TimeSpan.FromMinutes(2), "CertificateRequests were not deleted.");
    }

    public void Dispose()
    {
        if (_serverClient is null)
        {
            return;
        }

        try
        {
            _serverClient.DeleteNamespacedAsync<V1Status>(Namespace, _name, CancellationToken.None).GetAwaiter().GetResult();
        }
        catch (k8s.Autorest.HttpOperationException)
        {
            // Already deleted.
        }

        try
        {
            _kubernetes.CoreV1.DeleteNamespacedConfigMap(AdditionalCertificates, Namespace);
        }
        catch (k8s.Autorest.HttpOperationException)
        {
            // Never created.
        }

        _serverClient.Dispose();
        _client?.Dispose();
    }

    [Fact]
    public async Task OperatorIssuesEccCertificates()
    {
        Assert.SkipUnless(Enabled, "Set OPCUA_GDS_PUSH_E2E=1 and run against a cluster prepared by tests/e2e/setup.sh.");

        // Only node-opcua: the .NET test server has no ECC certificate. The ECDSA CA did not issue the
        // operator's client certificate, so its CRL URL is configured.
        var server = await NewServerAsync(Devices["node-opcua"]);
        server.Spec.Certificate.Type = "NistP256";
        server.Spec.IssuerRef.Name = "openbao-opcua-ecc";
        server.Spec.TrustList = new TrustListSpec
        {
            CaBundleRef = new KeyReference { Name = "opcua-ca-both" },
            CrlDistributionPoints = ["http://openbao.pki.svc:8200/v1/pki-ecc/crl"],
        };
        await _servers.CreateNamespacedAsync(server, Namespace, Ct);

        server = await WaitForAsync(s => Condition(s, "Ready") == "True", TimeSpan.FromMinutes(3));
        Assert.Equal("CN=OpcUaGdsPush E2E ECC Root CA, O=opcua-gds-push", server.Status.Certificate!.Issuer);
        Assert.Equal(2, server.Status.TrustList?.TrustedCertificates);
        Assert.NotNull(server.Status.TrustList?.CrlNextUpdate);
    }

    private sealed record Device(string Name, string EndpointUrl, string ApplicationUri, string Subject)
    {
        public string Host => new Uri(EndpointUrl).Host;
    }

    private async Task<V1Alpha1OpcUaServer> NewServerAsync(Device device) => new()
    {
        ApiVersion = $"{V1Alpha1OpcUaServer.Group}/v1alpha1",
        Kind = "OpcUaServer",
        Metadata = new V1ObjectMeta { Name = _name, NamespaceProperty = Namespace },
        Spec = new OpcUaServerSpec
        {
            EndpointUrl = device.EndpointUrl,
            ApplicationUri = device.ApplicationUri,
            Certificate = new CertificateSpec
            {
                Subject = device.Subject,
                DnsNames = [device.Host],
            },
            IssuerRef = new IssuerRefSpec { Name = "openbao-opcua", Kind = "ClusterIssuer" },
            TrustList = new TrustListSpec
            {
                CaBundleRef = new KeyReference { Name = "opcua-ca" },
                AdditionalCertificatesRef = new KeyReference { Name = AdditionalCertificates },
            },
            CredentialsSecretRef = new LocalObjectReference { Name = "test-server-admin" },
            BootstrapFingerprints = await BootstrapFingerprintsAsync(device),
        },
    };

    private string AdditionalCertificates => _name + "-clients";

    private async Task ApplyAdditionalCertificatesAsync(params string[] pems)
    {
        var configMap = new V1ConfigMap
        {
            Metadata = new V1ObjectMeta { Name = AdditionalCertificates, NamespaceProperty = Namespace },
            Data = new Dictionary<string, string> { ["ca.crt"] = string.Concat(pems) },
        };
        try
        {
            await _kubernetes.CoreV1.ReplaceNamespacedConfigMapAsync(configMap, AdditionalCertificates, Namespace, cancellationToken: Ct);
        }
        catch (k8s.Autorest.HttpOperationException ex) when (ex.Response.StatusCode == System.Net.HttpStatusCode.NotFound)
        {
            await _kubernetes.CoreV1.CreateNamespacedConfigMapAsync(configMap, Namespace, cancellationToken: Ct);
        }
    }

    // Stable per name within a test run, so that "Client A" is the same certificate both times.
    private readonly Dictionary<string, string> _selfSigned = [];

    private string SelfSigned(string commonName)
    {
        if (!_selfSigned.TryGetValue(commonName, out var pem))
        {
            using var key = RSA.Create(2048);
            var request = new CertificateRequest($"CN={commonName}, O=opcua-gds-push e2e", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));
            pem = certificate.ExportCertificatePem() + "\n";
            _selfSigned[commonName] = pem;
        }

        return pem;
    }

    /// <summary>Deletes the operator pod that holds the leader lease and waits until a new leader is elected.</summary>
    private async Task DeleteLeaderAsync()
    {
        var leases = await _kubernetes.CoordinationV1.ListNamespacedLeaseAsync(OperatorNamespace, cancellationToken: Ct);
        var lease = Assert.Single(leases.Items, l => l.Spec.HolderIdentity is not null);
        var leader = lease.Spec.HolderIdentity;
        var pods = await _kubernetes.CoreV1.ListNamespacedPodAsync(OperatorNamespace, cancellationToken: Ct);
        Assert.True(pods.Items.Count(p => p.Status.Phase == "Running") >= 2, "The failover test needs two operator replicas.");
        var pod = Assert.Single(pods.Items, p => leader.StartsWith(p.Name(), StringComparison.Ordinal));
        await _kubernetes.CoreV1.DeleteNamespacedPodAsync(pod.Name(), OperatorNamespace, gracePeriodSeconds: 0, cancellationToken: Ct);
        await PollAsync(
            async () =>
            {
                var current = await _kubernetes.CoordinationV1.ReadNamespacedLeaseAsync(lease.Name(), OperatorNamespace, cancellationToken: Ct);
                return current.Spec.HolderIdentity is { } holder && holder != leader;
            },
            TimeSpan.FromMinutes(2),
            "No new leader was elected.");
    }

    /// <summary>The test servers print the fingerprints of their self-signed certificates on start.</summary>
    private async Task<IList<string>> BootstrapFingerprintsAsync(Device device)
    {
        var pods = await _kubernetes.CoreV1.ListNamespacedPodAsync(Namespace, labelSelector: $"app={device.Name}", cancellationToken: Ct);
        var pod = Assert.Single(pods.Items, p => p.Status.Phase == "Running");
        using var stream = await _kubernetes.CoreV1.ReadNamespacedPodLogAsync(pod.Name(), Namespace, cancellationToken: Ct);
        using var reader = new StreamReader(stream);
        var log = await reader.ReadToEndAsync(Ct);
        var fingerprints = log.Split('\n')
            .Where(l => l.StartsWith("BOOTSTRAP_FINGERPRINT ", StringComparison.Ordinal))
            .Select(l => l["BOOTSTRAP_FINGERPRINT ".Length..].Trim())
            .ToList();
        Assert.NotEmpty(fingerprints);
        return fingerprints;
    }

    private async Task PatchAsync(object patch) =>
        await _servers.PatchNamespacedAsync<V1Alpha1OpcUaServer>(
            new V1Patch(JsonSerializer.Serialize(patch), V1Patch.PatchType.MergePatch), Namespace, _name, Ct);

    private async Task<V1Alpha1OpcUaServer> WaitForAsync(Func<V1Alpha1OpcUaServer, bool> condition, TimeSpan timeout)
    {
        V1Alpha1OpcUaServer? last = null;
        try
        {
            await PollAsync(
                async () =>
                {
                    last = await _servers.ReadNamespacedAsync<V1Alpha1OpcUaServer>(Namespace, _name, Ct);
                    return condition(last);
                },
                timeout,
                "timeout");
            return last!;
        }
        catch (TimeoutException)
        {
            var conditions = last?.Status.Conditions.Select(c => $"{c.Type}={c.Status} {c.Reason}: {c.Message}") ?? [];
            throw new TimeoutException($"The resource did not reach the expected state within {timeout}. Conditions: {string.Join(" | ", conditions)}");
        }
    }

    private static async Task PollAsync(Func<Task<bool>> condition, TimeSpan timeout, string message)
    {
        var deadline = DateTimeOffset.UtcNow + timeout;
        while (!await condition())
        {
            if (DateTimeOffset.UtcNow > deadline)
            {
                throw new TimeoutException(message);
            }

            await Task.Delay(TimeSpan.FromSeconds(2), Ct);
        }
    }

    private async Task<List<string?>> EventReasonsAsync()
    {
        var events = await _kubernetes.CoreV1.ListNamespacedEventAsync(Namespace, fieldSelector: $"involvedObject.name={_name}", cancellationToken: Ct);
        return [.. events.Items.Select(e => e.Reason)];
    }

    private async Task<List<JsonElement>> CertificateRequestsAsync()
    {
        var list = (JsonElement)await _kubernetes.CustomObjects.ListNamespacedCustomObjectAsync(
            "cert-manager.io", "v1", Namespace, "certificaterequests", labelSelector: $"{ServerLabel}={_name}", cancellationToken: Ct);
        return [.. list.GetProperty("items").EnumerateArray()];
    }

    /// <summary>The metrics of the leader; the other replicas do not reconcile and report no servers.</summary>
    private async Task<string> MetricsAsync()
    {
        var leader = await LeaderPodAsync();
        using var stream = await _kubernetes.CoreV1.ConnectGetNamespacedPodProxyWithPathAsync($"{leader}:8080", OperatorNamespace, "metrics", cancellationToken: Ct);
        using var reader = new StreamReader(stream);
        return await reader.ReadToEndAsync(Ct);
    }

    private async Task<string> LeaderPodAsync()
    {
        var leases = await _kubernetes.CoordinationV1.ListNamespacedLeaseAsync(OperatorNamespace, cancellationToken: Ct);
        var holder = Assert.Single(leases.Items, l => l.Spec.HolderIdentity is not null).Spec.HolderIdentity;
        var pods = await _kubernetes.CoreV1.ListNamespacedPodAsync(OperatorNamespace, cancellationToken: Ct);
        return Assert.Single(pods.Items, p => holder.StartsWith(p.Name(), StringComparison.Ordinal)).Name();
    }

    private List<string> MetricLine(string metrics, string prefix) =>
        [.. metrics.Split('\n').Where(l => l.StartsWith(prefix, StringComparison.Ordinal) && l.Contains($"name=\"{_name}\"", StringComparison.Ordinal))];

    private static string? Condition(V1Alpha1OpcUaServer server, string type) =>
        server.Status.Conditions.FirstOrDefault(c => c.Type == type)?.Status;

    private static string? Reason(V1Alpha1OpcUaServer server, string type) =>
        server.Status.Conditions.FirstOrDefault(c => c.Type == type)?.Reason;

    private static void Log(string step) => TestContext.Current.SendDiagnosticMessage($"E2E: {step}");
}
