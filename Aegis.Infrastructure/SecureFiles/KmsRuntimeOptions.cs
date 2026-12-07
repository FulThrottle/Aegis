namespace Aegis.Infrastructure.SecureFiles;

public sealed record KmsRuntimeOptions(Uri? BaseUri, bool AllowLoopbackHttp)
{
    public bool IsConfigured => BaseUri is not null &&
        (BaseUri.Scheme == Uri.UriSchemeHttps ||
         (AllowLoopbackHttp && BaseUri.Scheme == Uri.UriSchemeHttp && BaseUri.IsLoopback));

    public static KmsRuntimeOptions FromEnvironment()
    {
        return FromSettings(Environment.GetEnvironmentVariable);
    }

    public static KmsRuntimeOptions FromSettings(Func<string, string?> setting)
    {
        var raw = setting("AEGIS_SANDBOX_KMS_BASE_URI");
        // This isolated working copy uses the same local stand in IDE and launcher runs.
        if (raw is null) return new(new Uri("http://127.0.0.1:18081"), true);
        var allow = string.Equals(setting("AEGIS_SANDBOX_KMS_ALLOW_LOOPBACK_HTTP"), "true",
            StringComparison.OrdinalIgnoreCase);
        return new(Uri.TryCreate(raw, UriKind.Absolute, out var uri) ? uri : null, allow);
    }
}
