using System.Text.Json;
using Aegis.Domain.Messaging;

namespace Aegis.Infrastructure.Messaging.Matrix;

public sealed class ElementConfigJsonBuilder
{
    public string Build(MessengerEndpointConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);

        var homeserver = new Dictionary<string, object>
        {
            {
                "m.homeserver",
                new
                {
                    base_url = configuration.MatrixBaseUrl.Value.ToString(),
                    server_name = configuration.ServerName.Value
                }
            }
        };

        var config = new Dictionary<string, object>
        {
            ["default_server_config"] = homeserver
        };

        return JsonSerializer.Serialize(config);
    }
}
