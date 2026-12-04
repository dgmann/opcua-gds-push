using System.Diagnostics;
using System.Diagnostics.Metrics;

namespace OpcUaGdsPush;

/// <summary>
/// Names of the <see cref="ActivitySource"/> and <see cref="Meter"/> of the core. Register
/// <see cref="Name"/> with OpenTelemetry to collect traces and metrics.
/// </summary>
public static class GdsPushDiagnostics
{
    /// <summary>Name of the activity source and the meter.</summary>
    public const string Name = "OpcUaGdsPush";

    internal static readonly ActivitySource ActivitySource = new(Name);

    internal static readonly Meter Meter = new(Name);

    internal static readonly Counter<long> Renewals = Meter.CreateCounter<long>(
        "opcua_gds_push.renewals", description: "Certificate renewals by outcome.");

    internal static readonly Counter<long> TrustListUpdates = Meter.CreateCounter<long>(
        "opcua_gds_push.trust_list_updates", description: "Trust list updates by outcome.");

    internal static readonly Histogram<double> RenewalDuration = Meter.CreateHistogram<double>(
        "opcua_gds_push.renewal.duration", unit: "s", description: "Duration of certificate renewals.");
}
