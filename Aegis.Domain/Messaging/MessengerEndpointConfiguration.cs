namespace Aegis.Domain.Messaging;

public sealed record MessengerEndpointConfiguration
{
    public MessengerEndpointConfiguration(
        MatrixServerName serverName,
        MatrixBaseUrl matrixBaseUrl,
        ElementWebUrl elementWebUrl)
    {
        ServerName = serverName;
        MatrixBaseUrl = matrixBaseUrl;
        ElementWebUrl = elementWebUrl;
    }

    public MatrixServerName ServerName { get; }

    public MatrixBaseUrl MatrixBaseUrl { get; }

    public ElementWebUrl ElementWebUrl { get; }
}
