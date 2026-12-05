using k8s.Models;
using OpcUaGdsPush.Operator.Entities;
using OpcUaGdsPush.Operator.Kubernetes;
using Xunit;

namespace OpcUaGdsPush.Operator.Tests;

public sealed class ReferenceIndexTests
{
    [Fact]
    public void IndexesCredentialsCaBundleAndAdditionalCertificates()
    {
        var index = new ReferenceIndex();
        var server = Server("press4", credentials: "press4-admin", caBundle: "opcua-ca");
        server.Spec.TrustList.AdditionalCertificatesRef = new KeyReference { Kind = "Secret", Name = "clients" };

        index.Update(server);

        Assert.Equal(["press4"], index.ServersReferencing(new("Secret", "plant", "press4-admin")));
        Assert.Equal(["press4"], index.ServersReferencing(new("ConfigMap", "plant", "opcua-ca")));
        Assert.Equal(["press4"], index.ServersReferencing(new("Secret", "plant", "clients")));
        Assert.Empty(index.ServersReferencing(new("Secret", "other", "press4-admin")));
        Assert.Equal(3, index.References().Count);
    }

    [Fact]
    public void SharedObjectsListEveryServer()
    {
        var index = new ReferenceIndex();
        index.Update(Server("press4", credentials: "press4-admin", caBundle: "opcua-ca"));
        index.Update(Server("press5", credentials: "press5-admin", caBundle: "opcua-ca"));

        Assert.Equal(["press4", "press5"], index.ServersReferencing(new("ConfigMap", "plant", "opcua-ca")).Order());
        Assert.Equal(3, index.References().Count);
    }

    [Fact]
    public void UpdateReplacesOldReferences()
    {
        var index = new ReferenceIndex();
        index.Update(Server("press4", credentials: "old-admin", caBundle: "opcua-ca"));

        index.Update(Server("press4", credentials: "new-admin", caBundle: "opcua-ca"));

        Assert.Empty(index.ServersReferencing(new("Secret", "plant", "old-admin")));
        Assert.Equal(["press4"], index.ServersReferencing(new("Secret", "plant", "new-admin")));
        Assert.DoesNotContain(new ReferenceIndex.ObjectKey("Secret", "plant", "old-admin"), index.References());
    }

    [Fact]
    public void RemoveForgetsTheServer()
    {
        var index = new ReferenceIndex();
        index.Update(Server("press4", credentials: "press4-admin", caBundle: "opcua-ca"));
        index.Update(Server("press5", credentials: "press5-admin", caBundle: "opcua-ca"));

        index.Remove("plant", "press4");
        index.Remove("plant", "unknown");

        Assert.Empty(index.ServersReferencing(new("Secret", "plant", "press4-admin")));
        Assert.Equal(["press5"], index.ServersReferencing(new("ConfigMap", "plant", "opcua-ca")));
        Assert.Equal(2, index.References().Count);
    }

    [Fact]
    public void ObservedVersionsAreForgottenWithTheLastServer()
    {
        var index = new ReferenceIndex();
        index.Update(Server("press4", credentials: "press4-admin", caBundle: "opcua-ca"));
        index.Update(Server("press5", credentials: "press5-admin", caBundle: "opcua-ca"));
        index.Observe("ConfigMap", "plant", "opcua-ca", "41");
        index.Observe("Secret", "plant", "press4-admin", null);
        var caBundle = new ReferenceIndex.ObjectKey("ConfigMap", "plant", "opcua-ca");

        Assert.Equal("41", index.ObservedVersion(caBundle));
        Assert.Equal(string.Empty, index.ObservedVersion(new("Secret", "plant", "press4-admin")));
        Assert.Null(index.ObservedVersion(new("Secret", "plant", "press5-admin")));

        index.Remove("plant", "press4");
        Assert.Equal("41", index.ObservedVersion(caBundle));
        Assert.Null(index.ObservedVersion(new("Secret", "plant", "press4-admin")));

        index.Remove("plant", "press5");
        Assert.Null(index.ObservedVersion(caBundle));
    }

    private static V1Alpha1OpcUaServer Server(string name, string credentials, string caBundle) => new()
    {
        Metadata = new V1ObjectMeta { Name = name, NamespaceProperty = "plant" },
        Spec = new OpcUaServerSpec
        {
            CredentialsSecretRef = new LocalObjectReference { Name = credentials },
            TrustList = new TrustListSpec { CaBundleRef = new KeyReference { Kind = "ConfigMap", Name = caBundle } },
        },
    };
}
