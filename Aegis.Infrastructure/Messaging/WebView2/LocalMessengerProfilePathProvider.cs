using Aegis.Application.Abstractions.Messaging;

namespace Aegis.Infrastructure.Messaging.WebView2;

public sealed class LocalMessengerProfilePathProvider : IMessengerProfilePathProvider
{
    public string GetUserDataFolder()
    {
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

        var path = Path.Combine(localAppData, "AegisSandbox", "Messenger", "ElementWebView2");
        var profile = Environment.GetEnvironmentVariable("AEGIS_SANDBOX_ELEMENT_PROFILE");
        if (string.IsNullOrWhiteSpace(profile)) return path;
        if (profile.Length > 32 || profile.Any(c => !char.IsAsciiLetterOrDigit(c) && c != '-'))
            throw new ArgumentException("Sandbox profile must contain only ASCII letters, digits or hyphens.");
        return Path.Combine(path, profile);
    }
}
