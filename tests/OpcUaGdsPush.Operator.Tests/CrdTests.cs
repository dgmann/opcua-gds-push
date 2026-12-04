using System.Reflection;
using System.Runtime.InteropServices;
using k8s;
using KubeOps.Transpiler;
using OpcUaGdsPush.Operator.Entities;
using Xunit;

namespace OpcUaGdsPush.Operator.Tests;

/// <summary>
/// The CRD in <c>deploy/crds</c> is generated from <see cref="V1Alpha1OpcUaServer"/>. This test fails when they
/// differ; run it with <c>OPCUA_GDS_PUSH_UPDATE_CRD=1</c> to rewrite the file.
/// </summary>
public sealed class CrdTests
{
    private const string FileName = "opcuaservers.opcuagdspush.dgmann.github.io.yaml";

    [Fact]
    public void CheckedInCrdMatchesTheEntity()
    {
        var generated = Generate();
        var path = Path.Combine(RepositoryRoot(), "deploy", "crds", FileName);

        if (Environment.GetEnvironmentVariable("OPCUA_GDS_PUSH_UPDATE_CRD") == "1")
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllText(path, generated);
        }

        Assert.True(File.Exists(path), $"{path} is missing; run the tests with OPCUA_GDS_PUSH_UPDATE_CRD=1.");
        Assert.Equal(generated, File.ReadAllText(path).ReplaceLineEndings("\n"));
    }

    [Fact]
    public void CrdHasTheExpectedShape()
    {
        var crd = KubernetesYaml.Deserialize<k8s.Models.V1CustomResourceDefinition>(Generate());

        Assert.Equal(V1Alpha1OpcUaServer.Group, crd.Spec.Group);
        Assert.Equal("Namespaced", crd.Spec.Scope);
        Assert.Equal(["opcua"], crd.Spec.Names.ShortNames);
        var version = Assert.Single(crd.Spec.Versions);
        Assert.Equal("v1alpha1", version.Name);
        Assert.NotNull(version.Subresources?.Status);
        var spec = version.Schema.OpenAPIV3Schema.Properties["spec"];
        Assert.Contains("endpointUrl", spec.Required);
        Assert.Contains("credentialsSecretRef", spec.Required);
        Assert.Equal(["RsaSha256", "NistP256", "NistP384"], spec.Properties["certificate"].Properties["type"].EnumProperty.Select(e => e.ToString()));
    }

    private static string Generate()
    {
        var runtime = Directory.GetFiles(RuntimeEnvironment.GetRuntimeDirectory(), "*.dll");
        var local = Directory.GetFiles(AppContext.BaseDirectory, "*.dll");
        var paths = runtime.Concat(local.Where(l => !runtime.Any(r => Path.GetFileName(r) == Path.GetFileName(l))));
        using var context = new MetadataLoadContext(new PathAssemblyResolver(paths));
        var assembly = context.LoadFromAssemblyPath(typeof(V1Alpha1OpcUaServer).Assembly.Location);
        var crd = context.Transpile(assembly.GetType(typeof(V1Alpha1OpcUaServer).FullName!)!);
        crd.ApiVersion = "apiextensions.k8s.io/v1";
        crd.Kind = "CustomResourceDefinition";
        return KubernetesYaml.Serialize(crd).ReplaceLineEndings("\n");
    }

    private static string RepositoryRoot()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "OpcUaGdsPush.slnx")))
        {
            directory = directory.Parent;
        }

        return directory?.FullName ?? throw new InvalidOperationException("The repository root was not found.");
    }
}
