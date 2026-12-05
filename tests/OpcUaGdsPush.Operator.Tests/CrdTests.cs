using System.Reflection;
using System.Runtime.InteropServices;
using k8s;
using k8s.Models;
using KubeOps.Transpiler;
using OpcUaGdsPush.Operator.Controllers;
using OpcUaGdsPush.Operator.Entities;
using Xunit;

namespace OpcUaGdsPush.Operator.Tests;

/// <summary>
/// The CRD and the RBAC rules in <c>deploy</c> are generated from <see cref="V1Alpha1OpcUaServer"/> and the
/// RBAC attributes of <see cref="OpcUaServerController"/>. These tests fail when the files are stale; run them
/// with <c>OPCUA_GDS_PUSH_UPDATE_MANIFESTS=1</c> to rewrite the files.
/// </summary>
public sealed class CrdTests
{
    private const string CrdFileName = "opcuaservers.opcuagdspush.dgmann.github.io.yaml";

    public static TheoryData<string> CrdPaths =>
    [
        Path.Combine("deploy", "crds", CrdFileName),
        Path.Combine("deploy", "helm", "opcua-gds-push", "crds", CrdFileName),
    ];

    [Theory]
    [MemberData(nameof(CrdPaths))]
    public void CheckedInCrdMatchesTheEntity(string path) => AssertGenerated(path, GenerateCrd());

    [Fact]
    public void ChartRbacRulesMatchTheController() =>
        AssertGenerated(Path.Combine("deploy", "helm", "opcua-gds-push", "files", "rbac-rules.yaml"), GenerateRules());

    [Fact]
    public void CrdHasTheExpectedShape()
    {
        var crd = KubernetesYaml.Deserialize<V1CustomResourceDefinition>(GenerateCrd());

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

    [Fact]
    public void RbacRulesAreMinimal()
    {
        var rules = KubernetesYaml.Deserialize<List<V1PolicyRule>>(GenerateRules());

        Assert.DoesNotContain(rules, r => r.Verbs.Contains("*"));
        Assert.Equal(["get"], Assert.Single(rules, r => r.Resources.Contains("secrets")).Verbs);
        Assert.Contains(rules, r => r.Resources.SequenceEqual(["opcuaservers/status"]));
    }

    private static void AssertGenerated(string relativePath, string generated)
    {
        var path = Path.Combine(RepositoryRoot(), relativePath);
        if (Environment.GetEnvironmentVariable("OPCUA_GDS_PUSH_UPDATE_MANIFESTS") == "1")
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllText(path, generated);
        }

        Assert.True(File.Exists(path), $"{path} is missing; run the tests with OPCUA_GDS_PUSH_UPDATE_MANIFESTS=1.");
        Assert.Equal(generated, File.ReadAllText(path).ReplaceLineEndings("\n"));
    }

    private static string GenerateCrd()
    {
        using var context = CreateContext();
        var assembly = context.LoadFromAssemblyPath(typeof(V1Alpha1OpcUaServer).Assembly.Location);
        var crd = context.Transpile(assembly.GetType(typeof(V1Alpha1OpcUaServer).FullName!)!);
        crd.ApiVersion = "apiextensions.k8s.io/v1";
        crd.Kind = "CustomResourceDefinition";
        LimitListItems(crd.Spec.Versions.Single().Schema.OpenAPIV3Schema.Properties["spec"]);
        return KubernetesYaml.Serialize(crd).ReplaceLineEndings("\n");
    }

    /// <summary>
    /// Sets maxLength on the items of string lists, which the transpiler cannot express. Without it, the
    /// API server estimates the cost of the CEL rules on these lists as too high and rejects the CRD.
    /// </summary>
    private static void LimitListItems(V1JSONSchemaProps spec)
    {
        (string[] Path, long MaxLength)[] limits =
        [
            (["bootstrapFingerprints"], 95), // 32 bytes as hex with colons
            (["certificate", "dnsNames"], 253),
            (["certificate", "ipAddresses"], 45), // longest textual IPv6 address
            (["trustList", "crlDistributionPoints"], 2048),
        ];
        foreach (var (path, maxLength) in limits)
        {
            var property = path.Aggregate(spec, (schema, name) => schema.Properties[name]);
            property.Items = new V1JSONSchemaProps { Type = "string", MaxLength = maxLength };
        }
    }

    private static string GenerateRules()
    {
        using var context = CreateContext();
        var assembly = context.LoadFromAssemblyPath(typeof(OpcUaServerController).Assembly.Location);
        var controller = assembly.GetType(typeof(OpcUaServerController).FullName!)!;
        var rules = context.Transpile(controller.GetCustomAttributesData()).ToList();
        return "# Generated from the RBAC attributes of OpcUaServerController; see CrdTests.\n" +
            KubernetesYaml.Serialize(rules).ReplaceLineEndings("\n");
    }

    private static MetadataLoadContext CreateContext()
    {
        var runtime = Directory.GetFiles(RuntimeEnvironment.GetRuntimeDirectory(), "*.dll");
        var local = Directory.GetFiles(AppContext.BaseDirectory, "*.dll");
        var aspnet = Path.Combine(Path.GetDirectoryName(Path.GetDirectoryName(RuntimeEnvironment.GetRuntimeDirectory().TrimEnd('/', '\\'))!)!, "Microsoft.AspNetCore.App");
        var aspnetFiles = Directory.Exists(aspnet)
            ? Directory.GetFiles(Directory.GetDirectories(aspnet).Order(StringComparer.Ordinal).Last(), "*.dll")
            : [];
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var paths = runtime.Concat(aspnetFiles).Concat(local).Where(p => names.Add(Path.GetFileName(p)));
        return new MetadataLoadContext(new PathAssemblyResolver(paths));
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
