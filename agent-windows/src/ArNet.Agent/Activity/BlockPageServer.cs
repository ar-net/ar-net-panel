using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Text;

namespace ArNet.Agent.Activity;

/// <summary>
/// Serves Axence-style block HTML on the host LAN IP :80.
/// Uses a raw TcpListener (not HttpListener/http.sys) so requests whose Host header
/// is the blocked domain still receive the page after hosts-file sinkholing.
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
    private TcpListener? _listener;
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
            if (_enabled && _listener is not null && bindIpv4 == _bindIp)
                return;
            _bindIp = bindIpv4;
            StartLocked(bindIpv4);
            _enabled = _listener is not null;
        }
    }

    private void StartLocked(string bindIpv4)
    {
        StopLocked();

        // Prefer the sinkhole LAN IP; fall back to any/loopback so HTTP still works if the NIC IP is odd.
        foreach (var ep in BindEndpoints(bindIpv4))
        {
            try
            {
                var listener = new TcpListener(ep);
                listener.Server.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                listener.Start();
                _listener = listener;
                EnsureFirewallRule();
                _cts = new CancellationTokenSource();
                var ct = _cts.Token;
                _loop = Task.Run(() => AcceptLoop(listener, ct), ct);
                _log.LogInformation("BlockPageServer listening on {Endpoint} (sink {Sink})", ep, bindIpv4);
                return;
            }
            catch (Exception ex)
            {
                _log.LogWarning(ex, "BlockPageServer: cannot bind {Endpoint} (port 80 busy or brak uprawnień?)", ep);
            }
        }
    }

    private static IEnumerable<IPEndPoint> BindEndpoints(string bindIpv4)
    {
        if (IPAddress.TryParse(bindIpv4, out var ip) && !IPAddress.IsLoopback(ip))
            yield return new IPEndPoint(ip, 80);
        yield return new IPEndPoint(IPAddress.Any, 80);
        yield return new IPEndPoint(IPAddress.Loopback, 80);
    }

    private void StopLocked()
    {
        try { _cts?.Cancel(); } catch { /* ignore */ }
        try { _listener?.Stop(); } catch { /* ignore */ }
        _listener = null;
        _cts = null;
        _loop = null;
    }

    private async Task AcceptLoop(TcpListener listener, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            TcpClient client;
            try { client = await listener.AcceptTcpClientAsync(ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            catch (SocketException) { break; }
            catch (Exception ex)
            {
                _log.LogDebug(ex, "BlockPageServer accept");
                continue;
            }
            _ = Task.Run(() => Serve(client), CancellationToken.None);
        }
    }

    private void Serve(TcpClient client)
    {
        using (client)
        {
            try
            {
                client.ReceiveTimeout = 5000;
                client.SendTimeout = 5000;
                using var stream = client.GetStream();
                var req = ReadHttpRequest(stream);
                if (req is null) return;

                string html;
                lock (_gate) html = _html;
                var host = req.Host;
                if (host.Contains(':')) host = host.Split(':')[0];
                html = html.Replace("{{host}}", WebUtility.HtmlEncode(host), StringComparison.OrdinalIgnoreCase)
                           .Replace("{{url}}", WebUtility.HtmlEncode(req.Url), StringComparison.OrdinalIgnoreCase);

                var bytes = Encoding.UTF8.GetBytes(html);
                var header =
                    "HTTP/1.1 200 OK\r\n" +
                    "Content-Type: text/html; charset=utf-8\r\n" +
                    "Content-Length: " + bytes.Length + "\r\n" +
                    "Cache-Control: no-store\r\n" +
                    "Connection: close\r\n" +
                    "X-ArNet-Block: 1\r\n" +
                    "\r\n";
                var hdr = Encoding.ASCII.GetBytes(header);
                stream.Write(hdr, 0, hdr.Length);
                stream.Write(bytes, 0, bytes.Length);
                stream.Flush();
            }
            catch (Exception ex)
            {
                _log.LogDebug(ex, "BlockPageServer serve");
            }
        }
    }

    private sealed record HttpReq(string Host, string Url);

    private static HttpReq? ReadHttpRequest(NetworkStream stream)
    {
        var buf = new byte[8192];
        var n = stream.Read(buf, 0, buf.Length);
        if (n <= 0) return null;
        var text = Encoding.ASCII.GetString(buf, 0, n);
        var lines = text.Split('\n');
        if (lines.Length == 0) return null;

        var requestLine = lines[0].TrimEnd('\r');
        var parts = requestLine.Split(' ', 3, StringSplitOptions.RemoveEmptyEntries);
        var path = parts.Length >= 2 ? parts[1] : "/";
        var host = "";
        foreach (var raw in lines.Skip(1))
        {
            var line = raw.TrimEnd('\r');
            if (line.Length == 0) break;
            if (line.StartsWith("Host:", StringComparison.OrdinalIgnoreCase))
                host = line[5..].Trim();
        }
        var url = string.IsNullOrEmpty(host) ? path : "http://" + host + path;
        return new HttpReq(host, url);
    }

    /// <summary>Allow inbound TCP/80 so browsers hitting the host LAN IP reach the block page.</summary>
    private void EnsureFirewallRule()
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "netsh",
                Arguments = "advfirewall firewall add rule name=\"ArNet Block Page\" dir=in action=allow protocol=TCP localport=80 profile=any",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            using var p = Process.Start(psi);
            p?.WaitForExit(8000);
        }
        catch (Exception ex)
        {
            _log.LogDebug(ex, "BlockPageServer: firewall rule");
        }
    }

    public void Dispose()
    {
        lock (_gate) StopLocked();
    }
}
