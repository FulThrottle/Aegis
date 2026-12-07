using Aegis.Application.Abstractions.Messaging;
using Aegis.Domain.Messaging;

namespace Aegis.Infrastructure.Messaging.Matrix;

public sealed class StaticMessengerConfigurationProvider : IMessengerConfigurationProvider
{
    private readonly MessengerEndpointConfiguration _configuration;

    public StaticMessengerConfigurationProvider()
        : this(CreateDevelopmentDefaults())
    {
    }

    public StaticMessengerConfigurationProvider(MessengerEndpointConfiguration configuration)
    {
        _configuration = configuration;
    }

    public Task<MessengerConfigurationResult> GetConfigurationAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        return Task.FromResult(MessengerConfigurationResult.Success(_configuration));
    }

    public static MessengerEndpointConfiguration CreateDevelopmentDefaults() => CreateSandboxDefaults(Environment.GetEnvironmentVariable);

    public static MessengerEndpointConfiguration CreateSandboxDefaults(Func<string, string?> readSetting) =>
        new(
            new MatrixServerName(readSetting("AEGIS_SANDBOX_MATRIX_SERVER_NAME") ?? "aegis.localhost"),
            new MatrixBaseUrl(Endpoint(readSetting, "AEGIS_SANDBOX_MATRIX_BASE_URI", "http://localhost:18008")),
            new ElementWebUrl(Endpoint(readSetting, "AEGIS_SANDBOX_ELEMENT_BASE_URI", "http://localhost:18084")));
    private static Uri Endpoint(Func<string, string?> readSetting, string name, string fallback)
    {
        var uri = new Uri(readSetting(name) ?? fallback);
        if (!uri.IsAbsoluteUri || !string.IsNullOrEmpty(uri.UserInfo) ||
            (uri.Scheme != "https" && !(uri.Scheme == "http" && uri.IsLoopback)))
            throw new ArgumentException("Messenger requires HTTPS or an explicit loopback endpoint.");
        return uri;
    }
}
