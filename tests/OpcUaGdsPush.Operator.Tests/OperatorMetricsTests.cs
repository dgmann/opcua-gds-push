using System.Diagnostics.Metrics;
using Microsoft.Extensions.DependencyInjection;
using OpcUaGdsPush.Operator.Reconciliation;
using Xunit;

namespace OpcUaGdsPush.Operator.Tests;

public sealed class OperatorMetricsTests
{
    [Fact]
    public void GaugesReportEachServerUntilItIsRemoved()
    {
        using var services = new ServiceCollection().AddMetrics().BuildServiceProvider();
        using var metrics = new OperatorMetrics(services.GetRequiredService<IMeterFactory>());
        var notAfter = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);

        metrics.Record("plant", "press4", notAfter, null, ready: true);
        metrics.Record("plant", "press5", null, null, ready: false);
        var first = Collect();
        metrics.Remove("plant", "press4");
        var second = Collect();

        Assert.Equal(1_800_000_000, Assert.Single(first, m => m.Instrument == "opcua_gds_push.certificate.expiry").Value);
        Assert.DoesNotContain(first, m => m.Instrument == "opcua_gds_push.trust_list.crl_next_update");
        Assert.Equal(
            ["plant/press4=1", "plant/press5=0"],
            first.Where(m => m.Instrument == "opcua_gds_push.server.ready").Select(m => $"{m.Server}={m.Value}").Order());
        Assert.Equal("plant/press5", Assert.Single(second, m => m.Instrument == "opcua_gds_push.server.ready").Server);
    }

    private static List<(string Instrument, string Server, long Value)> Collect()
    {
        var measurements = new List<(string, string, long)>();
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, l) =>
        {
            if (instrument.Meter.Name == OperatorMetrics.MeterName)
            {
                l.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>((instrument, value, tags, _) =>
        {
            var tagList = tags.ToArray();
            var ns = tagList.Single(t => t.Key == "namespace").Value;
            var name = tagList.Single(t => t.Key == "name").Value;
            measurements.Add((instrument.Name, $"{ns}/{name}", value));
        });
        listener.Start();
        listener.RecordObservableInstruments();
        return measurements;
    }
}
