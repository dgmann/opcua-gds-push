using KubeOps.Abstractions.Builder;
using KubeOps.Operator;
using OpcUaGdsPush;
using OpcUaGdsPush.Operator.Controllers;
using OpcUaGdsPush.Operator.Entities;
using OpcUaGdsPush.Operator.Kubernetes;
using OpcUaGdsPush.Operator.Reconciliation;

var builder = Host.CreateApplicationBuilder(args);

builder.Services.Configure<OperatorOptions>(builder.Configuration.GetSection("Operator"));
builder.Services.AddSingleton(OperatorNamespace.FromEnvironment());
builder.Services.AddSingleton<IClientIdentityProvider, SecretClientIdentityProvider>();
builder.Services.AddOpcUaGdsPush(o => o.Sessions = o.Sessions with
{
    WorkingDirectory = builder.Configuration["Operator:WorkingDirectory"],
});

// The cert-manager signer is created per resource (namespace, issuer, owner reference), so the
// reconciler builds the core's renewal workflow itself instead of resolving it from DI.
builder.Services.AddSingleton<ISignerFactory, CertManagerSignerFactory>();
builder.Services.AddSingleton<IClusterResources, ClusterResources>();
builder.Services.AddSingleton<OpcUaServerReconciler>();

builder.Services
    .AddKubernetesOperator(settings =>
    {
        settings.Name = "opcua-gds-push";
        settings.LeaderElectionType = LeaderElectionType.Single;
        settings.ReconcileStrategy = ReconcileStrategy.ByGeneration;
    })
    .AddController<OpcUaServerController, V1Alpha1OpcUaServer>();

using var host = builder.Build();
await host.RunAsync().ConfigureAwait(false);
