using System.Net;
using System.Runtime.Versioning;
using System.Text;

namespace ArNet.Agent.Activity;

/// <summary>
/// Serves Axence-style block HTML on the host LAN IP :80.
/// Blocked domains in hosts point to that IP so the browser shows substituted content (HTTP).
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class BlockPageServer : IDisposable
{
    public const string DefaultHtml = """
<!DOCTYPE html>
<html lang="pl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Dostęp zablokowany</title>
<style>
  :root { color-scheme: light dark; }
  body { margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
    font-family: "Segoe UI", system-ui, sans-serif; background: #0f1419; color: #e8eef6; }
  .box { max-width: 28rem; padding: 2rem; text-align: center; }
  h1 { font-size: 1.35rem; font-weight: 650; margin: 0 0 .75rem; }
  p { margin: .4rem 0; line-height: 1.45; opacity: .88; }
  .host { margin-top: 1.25rem; font-size: .85rem; opacity: .55; word-break: break-all; }
</style>
</head>
<body>
  <div class="box">
    <h1>Dostęp do strony został zablokowany</h1>
    <p>Administrator zablokował dostęp do tej witryny.</p>
    <p class="host" id="h"></p>
  </div>
  <script>
    document.getElementById("h").textContent = location.hostname || "";
  </script>
</body>
</html>
""";

    private readonly object _gate = new();
    private HttpListener? _listener;
    private CancellationTokenSource? _cts;
    private Task? _loop;
    private string _html = DefaultHtml;
    private string _bindIp = "";
    private bool _enabled;
    private readonly ILogger _log;

    public BlockPageServer(ILogger log) => _log = log;

    public void Apply(bool enabled, string? html, string bindIpv4)
    {
        var body = string.IsNullOrWhiteSpace(html) ? DefaultHtml : html.Trim();
        if (body.Length > 100_000) body = body[..100_000];
        bindIpv4 = string.IsNullOrWhiteSpace(bindIpv4) ? BlockSinkhole.ResolveIpv4() : bindIpv4.Trim();

        lock (_gate)
        {
            _html = body;
            if (!enabled)
            {
                StopLocked();
                _enabled = false;
                _bindIp = "";
                return;
            }
            if (_enabled && _listener is { IsListening: true } && bindIpv4 == _bindIp)
                return;
            _bindIp = bindIpv4;
            StartLocked(bindIpv4);
            _enabled = _listener is { IsListening: true };
        }
    }

    private void StartLocked(string bindIpv4)
    {
        StopLocked();
        var listener = new HttpListener();
        var prefix = $"http://{bindIpv4}:80/";
        try { listener.Prefixes.Add(prefix); }
        catch (Exception ex)
        {
            _log.LogWarning(ex, "BlockPageServer: invalid prefix {Prefix}", prefix);
            try { listener.Close(); } catch { /* ignore */ }
            return;
        }
        try
        {
            listener.Start();
        }
        catch (Exception ex)
        {
            _log.LogWarning(ex, "BlockPageServer: cannot bind {Prefix} (port 80 busy or brak uprawnień?)", prefix);
            try { listener.Close(); } catch { /* ignore */ }
            return;
        }
        _listener = listener;
        _cts = new CancellationTokenSource();
        var ct = _cts.Token;
        _loop = Task.Run(() => AcceptLoop(listener, ct), ct);
        _log.LogInformation("BlockPageServer listening on {BindIp}:80", bindIpv4);
    }

    private void StopLocked()
    {
        try { _cts?.Cancel(); } catch { /* ignore */ }
        try { _listener?.Stop(); } catch { /* ignore */ }
        try { _listener?.Close(); } catch { /* ignore */ }
        _listener = null;
        _cts = null;
        _loop = null;
    }

    private async Task AcceptLoop(HttpListener listener, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested && listener.IsListening)
        {
            HttpListenerContext ctx;
            try { ctx = await listener.GetContextAsync().WaitAsync(ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }
            catch (HttpListenerException) { break; }
            catch (ObjectDisposedException) { break; }
            catch (Exception ex)
            {
                _log.LogDebug(ex, "BlockPageServer accept");
                continue;
            }
            _ = Task.Run(() => Serve(ctx), CancellationToken.None);
        }
    }

    private void Serve(HttpListenerContext ctx)
    {
        try
        {
            string html;
            lock (_gate) html = _html;
            var host = ctx.Request.UserHostName ?? ctx.Request.Headers["Host"] ?? "";
            if (host.Contains(':')) host = host.Split(':')[0];
            html = html.Replace("{{host}}", WebUtility.HtmlEncode(host), StringComparison.OrdinalIgnoreCase)
                       .Replace("{{url}}", WebUtility.HtmlEncode(ctx.Request.Url?.ToString() ?? ""), StringComparison.OrdinalIgnoreCase);

            var bytes = Encoding.UTF8.GetBytes(html);
            var res = ctx.Response;
            res.StatusCode = 200;
            res.ContentType = "text/html; charset=utf-8";
            res.ContentLength64 = bytes.Length;
            res.Headers["Cache-Control"] = "no-store";
            res.Headers["X-ArNet-Block"] = "1";
            res.OutputStream.Write(bytes, 0, bytes.Length);
            res.OutputStream.Close();
        }
        catch (Exception ex)
        {
            _log.LogDebug(ex, "BlockPageServer serve");
            try { ctx.Response.Abort(); } catch { /* ignore */ }
        }
    }

    public void Dispose()
    {
        lock (_gate) StopLocked();
    }
}