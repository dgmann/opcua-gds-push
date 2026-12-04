using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace OpcUaGdsPush;

/// <summary>Settings of the core, bound through <see cref="IOptions{TOptions}"/>.</summary>
public sealed class OpcUaGdsPushOptions
{
    /// <summary>Session settings.</summary>
    public PushSessionOptions Sessions { get; set; } = new();

    /// <summary>Renewal workflow settings.</summary>
    public CertificateRenewalOptions Renewal { get; set; } = new();

    /// <summary>Renewal policy settings.</summary>
    public RenewalPolicyOptions Policy { get; set; } = new();

    /// <summary>CRL retrieval settings.</summary>
    public CdpCrlSourceOptions CrlSource { get; set; } = new();
}

/// <summary>Registers the core services.</summary>
public static class ServiceCollectionExtensions
{
    /// <summary>
    /// Registers <see cref="IPushSessionFactory"/>, <see cref="CertificateRenewal"/>, <see cref="RenewalPolicy"/>
    /// and <see cref="ICrlSource"/> (<see cref="CdpCrlSource"/>). The consumer registers an
    /// <see cref="IClientIdentityProvider"/> and an <see cref="ICertificateSigner"/>.
    /// </summary>
    public static IServiceCollection AddOpcUaGdsPush(this IServiceCollection services, Action<OpcUaGdsPushOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        var options = services.AddOptions<OpcUaGdsPushOptions>();
        if (configure is not null)
        {
            options.Configure(configure);
        }

        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<IPushSessionFactory>(sp => new PushSessionFactory(
            sp.GetRequiredService<IClientIdentityProvider>(),
            sp.GetRequiredService<IOptions<OpcUaGdsPushOptions>>().Value.Sessions,
            sp.GetService<ILoggerFactory>()));
        services.TryAddSingleton(sp => new CertificateRenewal(
            sp.GetRequiredService<IPushSessionFactory>(),
            sp.GetRequiredService<ICertificateSigner>(),
            sp.GetRequiredService<IOptions<OpcUaGdsPushOptions>>().Value.Renewal,
            sp.GetRequiredService<TimeProvider>(),
            sp.GetService<ILogger<CertificateRenewal>>()));
        services.TryAddSingleton(sp => new RenewalPolicy(sp.GetRequiredService<IOptions<OpcUaGdsPushOptions>>().Value.Policy));
        services.TryAddSingleton<ICrlSource>(sp => new CdpCrlSource(
            new HttpClient { Timeout = TimeSpan.FromSeconds(30) },
            sp.GetRequiredService<IOptions<OpcUaGdsPushOptions>>().Value.CrlSource,
            sp.GetRequiredService<TimeProvider>(),
            sp.GetService<ILogger<CdpCrlSource>>()));
        return services;
    }
}
