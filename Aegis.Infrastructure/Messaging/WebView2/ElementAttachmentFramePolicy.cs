namespace Aegis.Infrastructure.Messaging.WebView2;

public static class ElementAttachmentFramePolicy
{
    public static bool IsTrustedDownloadFrame(Uri frame, Uri page) =>
        frame.IsAbsoluteUri && page.IsAbsoluteUri && string.IsNullOrEmpty(frame.UserInfo) &&
        (page.Scheme == "https" || page.Scheme == "http" && page.IsLoopback) &&
        frame.Scheme == page.Scheme && frame.IdnHost.Equals(page.IdnHost, StringComparison.OrdinalIgnoreCase) &&
        frame.Port == page.Port && frame.AbsolutePath == new Uri(page, "/usercontent/").AbsolutePath &&
        string.IsNullOrEmpty(frame.Query) && string.IsNullOrEmpty(frame.Fragment);
}
