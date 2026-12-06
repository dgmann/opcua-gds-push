using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using k8s.Models;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using OpcUaGdsPush.Core.IntegrationTests;
using OpcUaGdsPush.Operator.Entities;
using OpcUaGdsPush.Operator.Reconciliation;
using OpcUaGdsPush.TestServer;
using Xunit;

namespace OpcUaGdsPush.Operator.Tests;

public sealed class OpcUaServerReconcilerTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task FirstReconcileIssuesTheCertificateAndBecomesReady()
    {
        await using var fixture = await Fixture.StartAsync();
        var server = fixture.Resource();

        var outcome = await fixture.Reconciler.ReconcileAsync(server, Ct);

        AssertCondition(outcome.Status, OpcUaServerReconciler.ConditionReady, "True");
        AssertCondition(outcome.Status, OpcUaServerReconciler.ConditionReachable, "True");
        var certificate = Assert.IsType<CertificateStatus>(outcome.Status.Certificate);
        Assert.Equal(fixture.Env.Ca.Certificate.Subject, certificate.Issuer);
        Assert.Equal(ServerTrust.Fingerprint(await fixture.Env.CurrentServerCertificateAsync(Ct)), certificate.Fingerprint);
        Assert.Equal(1, outcome.Status.TrustList?.TrustedCertificates);
        Assert.NotNull(outcome.Status.TrustList?.CrlNextUpdate);
        Assert.Contains(outcome.Events, e => e.Reason == "CertificateIssued");
        Assert.Contains(outcome.Events, e => e.Reason == "TrustListUpdated");
        Assert.Equal(0, outcome.Status.Failures);
        Assert.Equal(1, outcome.Status.ObservedGeneration);

        // The next check is the CRL refresh or the renewal point, at most MaxRequeueInterval away.
        Assert.InRange(outcome.RequeueAfter!.Value, TimeSpan.FromMinutes(1), TimeSpan.FromHours(12));
    }

    [Fact]
    public async Task UnchangedResourceIsLeftAlone()
    {
        await using var fixture = await Fixture.StartAsync();
        var server = fixture.Resource();
        var first = await fixture.Reconciler.ReconcileAsync(server, Ct);
        var fingerprint = first.Status.Certificate!.Fingerprint;

        var second = await fixture.Reconciler.ReconcileAsync(server, Ct);

        Assert.Empty(second.Events);
        Assert.Equal(fingerprint, second.Status.Certificate!.Fingerprint);
        AssertCondition(second.Status, OpcUaServerReconciler.ConditionReady, "True");
    }

    [Fact]
    public async Task ChangedProfileTriggersARenewal()
    {
        await using var fixture = await Fixture.StartAsync();
        var server = fixture.Resource();
        var first = await fixture.Reconciler.ReconcileAsync(server, Ct);
        var fingerprint = first.Status.Certificate!.Fingerprint;

        server.Spec.Certificate.Duration = "240h";
        server.Metadata.Generation = 2;
        var second = await fixture.Reconciler.ReconcileAsync(server, Ct);

        Assert.NotEqual(fingerprint, second.Status.Certificate!.Fingerprint);
        Assert.Equal(TimeSpan.FromHours(240), second.Status.Certificate.NotAfter - second.Status.Certificate.NotBefore);
        Assert.Contains(second.Events, e => e.Reason == "CertificateIssued");
        Assert.DoesNotContain(second.Events, e => e.Reason == "TrustListUpdated");
    }

    [Fact]
    public async Task NewRenewRequestRenewsOnce()
    {
        await using var fixture = await Fixture.StartAsync();
        var server = fixture.Resource();
        var fingerprint = (await fixture.Reconciler.ReconcileAsync(server, Ct)).Status.Certificate!.Fingerprint;

        server.Spec.RenewRequest = "2026-12-04T10:00:00Z";
        var second = await fixture.Reconciler.ReconcileAsync(server, Ct);
        var renewed = second.Status.Certificate!.Fingerprint;
        var third = await fixture.Reconciler.ReconcileAsync(server, Ct);

        Assert.NotEqual(fingerprint, renewed);
        Assert.Equal(server.Spec.RenewRequest, second.Status.RenewRequest);
        Assert.Contains("manual request", Assert.Single(second.Events).Message, StringComparison.Ordinal);
        Assert.Empty(third.Events);
        Assert.Equal(renewed, third.Status.Certificate!.Fingerprint);
    }

    [Fact]
    public async Task AdditionalCertificateUpdatesOnlyTheTrustList()
    {
        await using var fixture = await Fixture.StartAsync();
        var server = fixture.Resource();
        var first = await fixture.Reconciler.ReconcileAsync(server, Ct);

        using var other = new OpcUaGdsPush.Testing.LocalTestSigner(new() { CaSubject = "CN=Client CA" });
        fixture.Resources.Set("ConfigMap", "clients", "ca.crt", other.Certificate.ExportCertificatePem());
        server.Spec.TrustList.AdditionalCertificatesRef = new KeyReference { Name = "clients" };
        var second = await fixture.Reconciler.ReconcileAsync(server, Ct);

        Assert.Equal(first.Status.Certificate!.Fingerprint, second.Status.Certificate!.Fingerprint);
        Assert.Equal(2, second.Status.TrustList!.TrustedCertificates);
        Assert.Equal("TrustListUpdated", Assert.Single(second.Events).Reason);
    }

    [Fact]
    public async Task ShortLivedCrlIsCheckedAgainAfterFourFifthsOfItsValidity()
    {
        // An 8 hour CRL: with an absolute one day margin it would be due on every reconcile.
        await using var fixture = await Fixture.StartAsync(ca => Crl(ca, age: TimeSpan.FromMinutes(5), remaining: TimeSpan.FromHours(8)));
        var server = fixture.Resource();

        var first = await fixture.Reconciler.ReconcileAsync(server, Ct);
        var second = await fixture.Reconciler.ReconcileAsync(server, Ct);

        Assert.NotNull(first.Status.TrustList?.CrlThisUpdate);
        Assert.InRange(first.RequeueAfter!.Value, TimeSpan.FromHours(6), TimeSpan.FromHours(6.5));
        Assert.Empty(second.Events);
        Assert.InRange(second.RequeueAfter!.Value, TimeSpan.FromHours(6), TimeSpan.FromHours(6.5));
    }

    [Fact]
    public async Task DueCrlWithoutANewerOneIsRetriedAfterATenthOfItsRemainingValidity()
    {
        // The CRL is within its refresh window, but the CA has not published a newer one yet.
        await using var fixture = await Fixture.StartAsync(ca => Crl(ca, age: TimeSpan.FromHours(7), remaining: TimeSpan.FromHours(1)));
        var server = fixture.Resource();

        var first = await fixture.Reconciler.ReconcileAsync(server, Ct);
        var second = await fixture.Reconciler.ReconcileAsync(server, Ct);

        AssertCondition(first.Status, OpcUaServerReconciler.ConditionReady, "True");
        Assert.InRange(first.RequeueAfter!.Value, TimeSpan.FromMinutes(5), TimeSpan.FromMinutes(6));
        Assert.Empty(second.Events);
        Assert.InRange(second.RequeueAfter!.Value, TimeSpan.FromMinutes(5), TimeSpan.FromMinutes(6));
    }

    [Fact]
    public async Task MissingCredentialsAreAConfigurationError()
    {
        await using var fixture = await Fixture.StartAsync();
        var server = fixture.Resource();
        server.Spec.CredentialsSecretRef.Name = "missing";

        var outcome = await fixture.Reconciler.ReconcileAsync(server, Ct);

        var ready = AssertCondition(outcome.Status, OpcUaServerReconciler.ConditionReady, "False");
        Assert.Equal("InvalidConfiguration", ready.Reason);
        Assert.Contains("missing", ready.Message, StringComparison.Ordinal);
        Assert.Equal(TimeSpan.FromMinutes(5), outcome.RequeueAfter);
        Assert.True(Assert.Single(outcome.Events).Warning);
    }

    [Fact]
    public async Task SubjectThatCannotBeRequestedIsAConfigurationError()
    {
        await using var fixture = await Fixture.StartAsync();
        var server = fixture.Resource();
        server.Spec.Certificate.Subject = "CN=Press 4, E=admin@example.test";

        var outcome = await fixture.Reconciler.ReconcileAsync(server, Ct);

        var ready = AssertCondition(outcome.Status, OpcUaServerReconciler.ConditionReady, "False");
        Assert.Equal("InvalidConfiguration", ready.Reason);
        Assert.Contains("subject", ready.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Null(outcome.Status.Certificate);
    }

    [Fact]
    public async Task RejectedLoginBacksOffExponentially()
    {
        await using var fixture = await Fixture.StartAsync();
        var server = fixture.Resource();
        fixture.Resources.Set("Secret", "admin", "password", "wrong");

        var first = await fixture.Reconciler.ReconcileAsync(server, Ct);
        var second = await fixture.Reconciler.ReconcileAsync(server, Ct);

        var reachable = AssertCondition(second.Status, OpcUaServerReconciler.ConditionReachable, "False");
        Assert.Equal(nameof(GdsPushErrorKind.AccessDenied), reachable.Reason);
        AssertCondition(second.Status, OpcUaServerReconciler.ConditionReady, "False");
        Assert.Equal(TimeSpan.FromMinutes(1), first.RequeueAfter);
        Assert.Equal(TimeSpan.FromMinutes(2), second.RequeueAfter);
        Assert.Equal(2, second.Status.Failures);
        Assert.Null(second.Status.Certificate);
    }

    [Fact]
    public async Task DisabledResourceIsNotContacted()
    {
        await using var fixture = await Fixture.StartAsync();
        var server = fixture.Resource();
        server.Spec.Disabled = true;
        var before = await fixture.Env.CurrentServerCertificateAsync(Ct);

        var outcome = await fixture.Reconciler.ReconcileAsync(server, Ct);

        Assert.Equal("Disabled", AssertCondition(outcome.Status, OpcUaServerReconciler.ConditionReady, "False").Reason);
        Assert.Null(outcome.RequeueAfter);
        Assert.Equal(before, await fixture.Env.CurrentServerCertificateAsync(Ct));
    }

    [Fact]
    public void ConditionTransitionTimeChangesOnlyWithTheStatus()
    {
        var status = new OpcUaServerStatus();
        var t0 = DateTimeOffset.Parse("2026-01-01T00:00:00Z", System.Globalization.CultureInfo.InvariantCulture);

        OpcUaServerReconciler.SetCondition(status, "Ready", true, "A", "a", 1, t0);
        OpcUaServerReconciler.SetCondition(status, "Ready", true, "B", "b", 2, t0.AddHours(1));
        Assert.Equal(t0.UtcDateTime, status.Conditions[0].LastTransitionTime);
        Assert.Equal("B", status.Conditions[0].Reason);

        OpcUaServerReconciler.SetCondition(status, "Ready", false, "C", "c", 2, t0.AddHours(2));
        Assert.Equal(t0.AddHours(2).UtcDateTime, status.Conditions[0].LastTransitionTime);
        Assert.Single(status.Conditions);
    }

    private static V1Condition AssertCondition(OpcUaServerStatus status, string type, string expected)
    {
        var condition = Assert.Single(status.Conditions, c => c.Type == type);
        Assert.True(expected == condition.Status, $"{type} is {condition.Status} ({condition.Reason}: {condition.Message}), expected {expected}.");
        return condition;
    }

    private static CertificateRevocationList Crl(OpcUaGdsPush.Testing.LocalTestSigner ca, TimeSpan age, TimeSpan remaining)
    {
        var now = DateTimeOffset.UtcNow;
        var der = new CertificateRevocationListBuilder().Build(
            ca.Certificate, 1, now + remaining, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1, now - age);
        return CertificateRevocationList.Parse(der);
    }

    private sealed class Fixture : IAsyncDisposable
    {
        private Fixture(PushTestEnvironment env, Func<OpcUaGdsPush.Testing.LocalTestSigner, CertificateRevocationList>? createCrl)
        {
            Env = env;
            var crl = createCrl is null ? env.Ca.CreateCrl() : createCrl(env.Ca);
            var target = env.Target();
            Resources.Set("ConfigMap", "opcua-ca", "ca.crt", env.Ca.Certificate.ExportCertificatePem());
            Resources.Set("Secret", "admin", "username", target.Credentials.UserName);
            Resources.Set("Secret", "admin", "password", target.Credentials.Password);
            Reconciler = new OpcUaServerReconciler(
                env.Sessions,
                new SignerFactory(env.Ca),
                new FixedCrlSource(crl),
                new StaticClientIdentityProvider(env.Identity),
                Resources,
                Options.Create(new OperatorOptions()),
                TimeProvider.System,
                NullLogger<OpcUaServerReconciler>.Instance);
        }

        public PushTestEnvironment Env { get; }

        public FakeResources Resources { get; } = new();

        public OpcUaServerReconciler Reconciler { get; }

        public static async Task<Fixture> StartAsync(Func<OpcUaGdsPush.Testing.LocalTestSigner, CertificateRevocationList>? createCrl = null) =>
            new(await PushTestEnvironment.StartAsync(Ct), createCrl);

        public V1Alpha1OpcUaServer Resource() => new()
        {
            ApiVersion = $"{V1Alpha1OpcUaServer.Group}/v1alpha1",
            Kind = "OpcUaServer",
            Metadata = new V1ObjectMeta { Name = "test-server", NamespaceProperty = FakeResources.Namespace, Generation = 1, Uid = Guid.NewGuid().ToString() },
            Spec = new OpcUaServerSpec
            {
                EndpointUrl = Env.Server.EndpointUrl,
                ApplicationUri = PushTestServer.ApplicationUri,
                Certificate = new CertificateSpec { Subject = PushTestServer.SubjectName },
                IssuerRef = new IssuerRefSpec { Name = "local" },
                TrustList = new TrustListSpec { CaBundleRef = new KeyReference { Name = "opcua-ca" } },
                CredentialsSecretRef = new LocalObjectReference { Name = "admin" },
                BootstrapFingerprints = [.. Env.BootstrapFingerprints],
            },
        };

        public ValueTask DisposeAsync() => Env.DisposeAsync();
    }

    internal sealed class FakeResources : IClusterResources
    {
        public const string Namespace = "tests";

        private readonly Dictionary<(string, string, string), byte[]> _values = [];

        public void Set(string kind, string name, string key, string value) => _values[(kind, name, key)] = Encoding.UTF8.GetBytes(value);

        public Task<byte[]?> GetValueAsync(string kind, string @namespace, string name, string key, CancellationToken cancellationToken) =>
            Task.FromResult(@namespace == Namespace && _values.TryGetValue((kind, name, key), out var value) ? value : null);
    }

    /// <summary>Hands out the environment's CA without letting the reconciler dispose it.</summary>
    private sealed class SignerFactory(ICertificateSigner signer) : ISignerFactory
    {
        public ICertificateSigner Create(V1Alpha1OpcUaServer server) => new NonDisposingSigner(signer);

        private sealed class NonDisposingSigner(ICertificateSigner inner) : ICertificateSigner
        {
            public ValueTask<SigningResult> SignAsync(SigningRequest request, CancellationToken cancellationToken = default) =>
                inner.SignAsync(request, cancellationToken);
        }
    }

    private sealed class FixedCrlSource(CertificateRevocationList crl) : ICrlSource
    {
        public ValueTask<CertificateRevocationList> GetCrlAsync(X509Certificate2 issuer, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(crl);
    }
}
