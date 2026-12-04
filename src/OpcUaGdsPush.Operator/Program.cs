// The reconcile loop is added in phase 4 (see docs/spec.md). Until then the host only starts and stops.
var builder = Host.CreateApplicationBuilder(args);

using var host = builder.Build();
await host.RunAsync().ConfigureAwait(false);
