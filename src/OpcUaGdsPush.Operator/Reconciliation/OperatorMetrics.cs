using System.Collections.Concurrent;
using System.Diagnostics.Metrics;

namespace OpcUaGdsPush.Operator.Reconciliation;

/// <summary>
/// Per-server metrics of the operator. The core's meter counts renewals by outcome; this meter adds the
/// state of each <c>OpcUaServer</c>, so that an alert can fire before a certificate expires.
/// </summary>
internal sealed class OperatorMetrics : IDisposable
{
    public const string MeterName = "OpcUaGdsPush.Operator";

    private readonly Meter _meter;
    private readonly Counter<long> _failures;
    private readonly ConcurrentDictionary<(string Namespace, string Name), State> _servers = new();

    public OperatorMetrics(IMeterFactory meterFactory)
    {
        _meter = meterFactory.Create(MeterName);
        _meter.CreateObservableGauge(
            "opcua_gds_push.certificate.expiry",
            () => Observe(s => s.NotAfter?.ToUnixTimeSeconds()),
            unit: "s",
            description: "Expiry of the active certificate as Unix time.");
        _meter.CreateObservableGauge(
            "opcua_gds_push.trust_list.crl_next_update",
            () => Observe(s => s.CrlNextUpdate?.ToUnixTimeSeconds()),
            unit: "s",
            description: "Earliest nextUpdate of the CRLs in the applied trust list as Unix time.");
        _meter.CreateObservableGauge(
            "opcua_gds_push.server.ready",
            () => Observe(s => s.Ready ? 1 : 0),
            description: "1 if certificate and trust list of the server are current, otherwise 0.");
        _failures = _meter.CreateCounter<long>(
            "opcua_gds_push.reconcile.failures",
            description: "Failed reconciliations by server and error kind.");
    }

    public void Record(string @namespace, string name, DateTimeOffset? notAfter, DateTimeOffset? crlNextUpdate, bool ready) =>
        _servers[(@namespace, name)] = new State(notAfter, crlNextUpdate, ready);

    public void RecordFailure(string @namespace, string name, string kind) =>
        _failures.Add(1, new("namespace", @namespace), new("name", name), new("kind", kind));

    public void Remove(string @namespace, string name) => _servers.TryRemove((@namespace, name), out _);

    public void Dispose() => _meter.Dispose();

    private IEnumerable<Measurement<long>> Observe(Func<State, long?> value)
    {
        foreach (var ((ns, name), state) in _servers)
        {
            if (value(state) is { } v)
            {
                yield return new Measurement<long>(v, new("namespace", ns), new("name", name));
            }
        }
    }

    private sealed record State(DateTimeOffset? NotAfter, DateTimeOffset? CrlNextUpdate, bool Ready);
}
