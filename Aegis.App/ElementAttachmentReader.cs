using System.IO;
using System.Text.Json;
using Aegis.Application.Abstractions.Documents;
using Aegis.Domain.Documents;
using Aegis.Infrastructure.SecureFiles;
using Microsoft.Web.WebView2.Core;

namespace Aegis.App;

// One-shot attachment transport, no DOM inspection, persistent bridge or filesystem download.
internal static class ElementAttachmentReader
{
    private const int MaximumBytes = 32 * 1024 * 1024;

    public static bool TryGetContentType(string name, out DocumentContentType type)
    {
        type = Path.GetExtension(name).ToLowerInvariant() switch
        {
            ".txt" => DocumentContentType.PlainText,
            ".pdf" => DocumentContentType.Pdf,
            ".docx" => DocumentContentType.Docx,
            ".xlsx" => DocumentContentType.Xlsx,
            _ => DocumentContentType.Unknown
        };
        return type != DocumentContentType.Unknown;
    }

    private static async Task<string> EvaluateAsync(CoreWebView2 browser, Uri source, Uri page, string expression)
    {
        if (!source.AbsoluteUri.StartsWith("blob:null/", StringComparison.Ordinal))
            return await browser.CallDevToolsProtocolMethodAsync("Runtime.evaluate", JsonSerializer.Serialize(new
                { expression, awaitPromise = true, returnByValue = true }));

        // Element deliberately omits allow-same-origin on its usercontent download iframe.
        // Its blob:null URL must be fetched inside that exact frame, not the top-level page.
        using var tree = JsonDocument.Parse(await browser.CallDevToolsProtocolMethodAsync("Page.getFrameTree", "{}"));
        var candidates = new List<(string Id, string Url)>();
        void Visit(JsonElement node)
        {
            if (node.TryGetProperty("childFrames", out var children))
                foreach (var child in children.EnumerateArray())
                {
                    var frame = child.GetProperty("frame");
                    var frameUrl = frame.GetProperty("url").GetString();
                    if (Uri.TryCreate(frameUrl, UriKind.Absolute, out var uri) &&
                        Aegis.Infrastructure.Messaging.WebView2.ElementAttachmentFramePolicy.IsTrustedDownloadFrame(uri, page))
                        candidates.Add((frame.GetProperty("id").GetString()!, frameUrl!));
                    if (candidates.Count < 32) Visit(child);
                }
        }
        Visit(tree.RootElement.GetProperty("frameTree"));
        var rootId = tree.RootElement.GetProperty("frameTree").GetProperty("frame").GetProperty("id").GetString();
        using var targets = JsonDocument.Parse(await browser.CallDevToolsProtocolMethodAsync("Target.getTargets", "{}"));
        foreach (var target in targets.RootElement.GetProperty("targetInfos").EnumerateArray())
        {
            if (target.GetProperty("type").GetString() != "iframe" ||
                !target.TryGetProperty("parentFrameId", out var parentFrame) || parentFrame.GetString() != rootId) continue;
            var targetUrl = target.GetProperty("url").GetString();
            if (!Uri.TryCreate(targetUrl, UriKind.Absolute, out var uri) ||
                !Aegis.Infrastructure.Messaging.WebView2.ElementAttachmentFramePolicy.IsTrustedDownloadFrame(uri,page)) continue;
            var targetId = target.GetProperty("targetId").GetString()!;
            if (!candidates.Any(c => c.Id == targetId)) candidates.Add((targetId, targetUrl!));
        }
        foreach (var frame in candidates.Take(32))
        {
            if (browser.Source != page.AbsoluteUri) throw new InvalidOperationException("Page changed.");
            string? session = null;
            try
            {
                string world;
                try
                {
                    world = await browser.CallDevToolsProtocolMethodAsync("Page.createIsolatedWorld",
                        JsonSerializer.Serialize(new { frameId = frame.Id, worldName = "aegis-attachment-read", grantUniveralAccess = false }));
                }
                catch (Exception)
                {
                    // Sandboxed frames can be out of process. Attach only to the frame already
                    // proven to be a child of this WebView's trusted Element page.
                    using var attached = JsonDocument.Parse(await browser.CallDevToolsProtocolMethodAsync("Target.attachToTarget",
                        JsonSerializer.Serialize(new { targetId = frame.Id, flatten = true })));
                    session = attached.RootElement.GetProperty("sessionId").GetString();
                    using var remoteTree = JsonDocument.Parse(await browser.CallDevToolsProtocolMethodForSessionAsync(session, "Page.getFrameTree", "{}"));
                    var remoteFrame = remoteTree.RootElement.GetProperty("frameTree").GetProperty("frame");
                    if (!remoteFrame.TryGetProperty("parentId", out var parent) || parent.GetString() != rootId ||
                        remoteFrame.GetProperty("url").GetString() != frame.Url) continue;
                    world = await browser.CallDevToolsProtocolMethodForSessionAsync(session, "Page.createIsolatedWorld",
                        JsonSerializer.Serialize(new { frameId = frame.Id, worldName = "aegis-attachment-read", grantUniveralAccess = false }));
                }
                using var context = JsonDocument.Parse(world);
                var guarded = "(async()=>{if(location.href!==" + JsonSerializer.Serialize(frame.Url) +
                    ")throw Error('Frame changed');return await " + expression.Trim() + ";})()";
                var parameters = JsonSerializer.Serialize(new { expression = guarded, awaitPromise = true,
                    returnByValue = true, contextId = context.RootElement.GetProperty("executionContextId").GetInt32() });
                var output = await browser.CallDevToolsProtocolMethodForSessionAsync(session ?? "", "Runtime.evaluate", parameters);
                using var result = JsonDocument.Parse(output);
                if (!result.RootElement.TryGetProperty("exceptionDetails", out _) &&
                    result.RootElement.GetProperty("result").TryGetProperty("value", out var value) && value.ValueKind == JsonValueKind.String)
                    return output;
            }
            catch (Exception) { /* A different trusted download frame may own the selected opaque blob. */ }
            finally
            {
                if (session is not null)
                    try { await browser.CallDevToolsProtocolMethodAsync("Target.detachFromTarget", JsonSerializer.Serialize(new { sessionId = session })); }
                    catch (Exception) { }
            }
        }
        throw new InvalidDataException("No trusted Element download frame could read the attachment.");
    }


    public static async Task<DocumentPreviewSession> ReadAsync(CoreWebView2 browser, Uri source, Uri page,
        DocumentContentType contentType, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (browser.Source != page.AbsoluteUri) throw new InvalidOperationException("Page changed.");
        var origin = JsonSerializer.Serialize(page.GetLeftPart(UriPartial.Authority));
        var url = JsonSerializer.Serialize(source.AbsoluteUri);
        // Runtime.evaluate awaits the Promise; ExecuteScriptAsync would return an empty Promise object.
        var expression = $$"""
            (async () => {
              if (location.origin !== {{origin}}) throw Error('Origin changed');
              const controller = new AbortController();
              const timer = setTimeout(() => controller.abort(), 20000);
              const chunks = [];
              let total = 0;
              try {
                const response = await fetch({{url}}, {credentials:'include', redirect:'error', signal:controller.signal});
                if (!response.ok || !response.body) throw Error('Attachment unavailable');
                if (Number(response.headers.get('content-length')) > {{MaximumBytes}}) throw Error('Too large');
                const reader = response.body.getReader();
                try {
                  while (true) {
                    const {done,value} = await reader.read();
                    if (done) break;
                    total += value.length;
                    if (total > {{MaximumBytes}}) { value.fill(0); throw Error('Too large'); }
                    chunks.push(value);
                  }
                } finally { await reader.cancel(); }
                if (location.origin !== {{origin}}) throw Error('Origin changed');
                const bytes = new Uint8Array(total);
                let offset = 0;
                for (const chunk of chunks) { bytes.set(chunk,offset); offset += chunk.length; }
                try {
                  const pieces = [];
                  for (let i=0;i<bytes.length;i+=8192)
                    pieces.push(String.fromCharCode(...bytes.subarray(i,i+8192)));
                  return btoa(pieces.join(''));
                } finally { bytes.fill(0); }
              } finally {
                clearTimeout(timer);
                for (const chunk of chunks) chunk.fill(0);
              }
            })()
            """;
        var json = await EvaluateAsync(browser, source, page, expression);
        cancellationToken.ThrowIfCancellationRequested();
        if (browser.Source != page.AbsoluteUri) throw new InvalidOperationException("Page changed.");
        using var result = JsonDocument.Parse(json);
        if (result.RootElement.TryGetProperty("exceptionDetails", out _) ||
            !result.RootElement.GetProperty("result").TryGetProperty("value", out var value) ||
            value.ValueKind != JsonValueKind.String) throw new InvalidDataException("Attachment read failed.");
        var encoded = value.GetString() ?? throw new InvalidDataException();
        if (encoded.Length > ((MaximumBytes + 2) / 3) * 4) throw new InvalidDataException();
        var bytes = Convert.FromBase64String(encoded);
        return new DocumentPreviewSession(new DocumentId(Guid.NewGuid().ToString("D")), contentType,
            new ZeroingReadOnlyMemoryStream(bytes), new DocumentAccessPolicy());
    }
}
