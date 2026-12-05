using KubeOps.Abstractions.Builder;
using KubeOps.Operator;
using OpcUaGdsPush;
using OpcUaGdsPush.Operator.Controllers;
using OpcUaGdsPush.Operator.Entities;
using OpcUaGdsPush.Operator.Kubernetes;
using OpcUaGdsPush.Operator.Reconciliation;
using OpenTelemetry.Metrics;

var builder = WebApplication.CreateSlimBuilder(args);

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
builder.Services.AddSingleton<OperatorMetrics>();
builder.Services.AddSingleton<ReferenceIndex>();
builder.Services.AddHostedService<ReferenceWatcher>();

builder.Services.AddHealthChecks();
builder.Services.AddOpenTelemetry().WithMetrics(metrics => metrics
    .AddMeter(GdsPushDiagnostics.Name, OperatorMetrics.MeterName)
    .AddRuntimeInstrumentation()
    .AddPrometheusExporter());

builder.Services
    .AddKubernetesOperator(settings =>
    {
        settings.Name = "opcua-gds-push";
        settings.LeaderElectionType = LeaderElectionType.Single;
        settings.ReconcileStrategy = ReconcileStrategy.ByGeneration;
    })
    .AddController<OpcUaServerController, V1Alpha1OpcUaServer>();

var app = builder.Build();
app.MapHealthChecks("/healthz");
app.MapHealthChecks("/readyz");
app.MapPrometheusScrapingEndpoint("/metrics");
await app.RunAsync().ConfigureAwait(false);
