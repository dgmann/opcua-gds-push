using System.Security.Cryptography;
using Opc.Ua;
using Opc.Ua.Gds.Client;
using OpcUaGdsPush.Testing;
using Xunit;

namespace OpcUaGdsPush.StackBehavior.Tests;

/// <summary>
/// Pins the push management behaviour of UA-.NETStandard 2.0 that the renewal workflow in
/// docs/spec.md depends on. The findings are recorded in docs/adr/0001-stack-2.0-push.md.
/// </summary>
public sealed class PushManagementTests(ITestOutputHelper output)
{
    private static readonly NodeId RsaSha256 = ObjectTypeIds.RsaSha256ApplicationCertificateType;

    private static readonly CertificateProfile Profile = new()
    {
        CertificateType = CertificateType.RsaSha256,
        ApplicationUri = TestServer.PushTestServer.ApplicationUri,
        Subject = TestServer.PushTestServer.SubjectName,
        Lifetime = TimeSpan.FromDays(30),
    };

    [Fact]
    public async Task RenewalSucceedsWhenTrustListIsAppliedBeforeTheCertificate()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var environment = await PushEnvironment.StartAsync(ct);
        using var ca = new LocalTestSigner();

        // Transaction 1: trust list with CA and CRL.
        var client = await environment.ConnectAsync(ct);
        var group = client.DefaultApplicationGroup;
        await client.UpdateTrustListAsync(group, await WithCaAsync(client, group, ca, ct), 0, ct);
        await client.ApplyChangesAsync(ct);
        client = await ReconnectAsync(environment, client, ct);

        // Transaction 2: CSR with a new key, signed by the CA, then the certificate.
        var csr = await client.CreateSigningRequestAsync(
            group, RsaSha256, string.Empty, regeneratePrivateKey: true, Nonce(), ct);
        using var signed = await ca.SignAsync(new SigningRequest(ToArray(csr), Profile), ct);
        var issued = signed.Certificate;
        var applyRequired = await client.UpdateCertificateAsync(
            group, RsaSha256, ByteString.From(issued.RawData), string.Empty, default,
            new[] { ByteString.From(ca.Certificate.RawData) }, ct);
        output.WriteLine($"UpdateCertificate applyChangesRequired={applyRequired}");
        await client.ApplyChangesAsync(ct);
        client = await ReconnectAsync(environment, client, ct);

        var (_, certificates) = await client.GetCertificatesAsync(group, ct);
        Assert.Contains(Items(certificates), c => ToArray(c).AsSpan().SequenceEqual(issued.RawData));
        await client.DisposeAsync();
    }

    [Fact]
    public async Task CertificateFromANewIssuerIsRejectedWhileTheTrustListIsOnlyStaged()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var environment = await PushEnvironment.StartAsync(ct);
        using var ca = new LocalTestSigner();
        await using var client = await environment.ConnectAsync(ct);
        var group = client.DefaultApplicationGroup;

        await client.UpdateTrustListAsync(group, await WithCaAsync(client, group, ca, ct), 0, ct);
        var csr = await client.CreateSigningRequestAsync(
            group, RsaSha256, string.Empty, regeneratePrivateKey: true, Nonce(), ct);
        using var signed = await ca.SignAsync(new SigningRequest(ToArray(csr), Profile), ct);
        var issued = signed.Certificate;

        var exception = await Assert.ThrowsAnyAsync<ServiceResultException>(async () =>
            await client.UpdateCertificateAsync(
                group, RsaSha256, ByteString.From(issued.RawData), string.Empty, default,
                new[] { ByteString.From(ca.Certificate.RawData) }, ct));
        output.WriteLine($"UpdateCertificate in the same transaction: {exception.StatusCode}");
        await client.CancelChangesAsync(ct);
    }

    [Fact]
    public async Task SecondSessionCannotStageWhileATransactionIsOpen()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var environment = await PushEnvironment.StartAsync(ct);
        using var ca = new LocalTestSigner();
        await using var first = await environment.ConnectAsync(ct);
        await using var second = await environment.ConnectAsync(ct);
        var group = first.DefaultApplicationGroup;

        await first.UpdateTrustListAsync(group, await WithCaAsync(first, group, ca, ct), 0, ct);

        var exception = await Assert.ThrowsAnyAsync<ServiceResultException>(async () =>
            await second.UpdateTrustListAsync(group, await WithCaAsync(second, group, ca, ct), 0, ct));
        output.WriteLine($"Second session: {exception.StatusCode}");
        Assert.Equal(StatusCodes.BadTransactionPending, exception.StatusCode);
        await first.CancelChangesAsync(ct);
    }

    [Fact]
    public async Task CancelChangesDiscardsTheStagedTrustList()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var environment = await PushEnvironment.StartAsync(ct);
        using var ca = new LocalTestSigner();
        await using var client = await environment.ConnectAsync(ct);
        var group = client.DefaultApplicationGroup;

        await client.UpdateTrustListAsync(group, await WithCaAsync(client, group, ca, ct), 0, ct);
        await client.CancelChangesAsync(ct);

        var trustList = await client.ReadTrustListAsync(group, TrustListMasks.All, 0, ct);
        Assert.DoesNotContain(
            Items(trustList.TrustedCertificates),
            c => ToArray(c).AsSpan().SequenceEqual(ca.Certificate.RawData));
    }

    private static async Task<TrustListDataType> WithCaAsync(
        ServerPushConfigurationClient client, NodeId group, LocalTestSigner ca, CancellationToken ct)
    {
        var current = await client.ReadTrustListAsync(group, TrustListMasks.All, 0, ct);
        return new TrustListDataType
        {
            SpecifiedLists = (uint)TrustListMasks.All,
            TrustedCertificates = Items(current.TrustedCertificates).Append(ByteString.From(ca.Certificate.RawData)).ToArray(),
            TrustedCrls = Items(current.TrustedCrls).Append(ByteString.From(ca.CreateCrl().RawData.Span)).ToArray(),
            IssuerCertificates = current.IssuerCertificates,
            IssuerCrls = current.IssuerCrls,
        };
    }

    private static async Task<ServerPushConfigurationClient> ReconnectAsync(
        PushEnvironment environment, ServerPushConfigurationClient client, CancellationToken ct)
    {
        try
        {
            await client.DisconnectAsync(ct);
        }
        catch (ServiceResultException)
        {
            // ApplyChanges may already have closed the channel.
        }
        await client.DisposeAsync();
        return await environment.ConnectAsync(ct);
    }

    private static ByteString Nonce() => ByteString.From(RandomNumberGenerator.GetBytes(32));

    private static byte[] ToArray(ByteString value) => ((ReadOnlyMemory<byte>)value).ToArray();

    private static ByteString[] Items(ArrayOf<ByteString> values) => values.ToArray() ?? [];
}
