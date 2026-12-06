using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace ArNet.Agent.Activity;

/// <summary>
/// Serves Axence-style block HTML on the host LAN IP :80 (HTTP) and :443 (HTTPS).
/// Blocked domains in hosts point to that IP. HTTPS uses a local CA (BlockTlsAuthority)
/// so Chromium/Edge show the HTML page instead of a certificate error.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class BlockPageServer : IDisposable
{
    // Fallback when panel has not pushed custom block_page_html (Ar-Net / PDC Chat theme).
    public const string DefaultHtml = """
<!DOCTYPE html>
<html lang="pl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Dostęp zablokowany — Ar-Net</title>
<style>
:root{color-scheme:dark;--bg:#05060d;--ink:#f4f6ff;--muted:#d5daf2;--faint:#b7bdd6;--accent:#3bc7ff;--hot:#e21e80;--ice:#c0e4f0}
*{box-sizing:border-box}body{margin:0;min-height:100vh;font:400 16px/1.65 "Segoe UI",system-ui,sans-serif;color:var(--ink);
background:radial-gradient(900px 480px at 12% -10%,rgba(30,48,243,.32),transparent 55%),radial-gradient(700px 420px at 95% 0%,rgba(226,30,128,.16),transparent 50%),var(--bg)}
.wrap{max-width:42rem;margin:0 auto;padding:2.5rem 1.25rem}.center{text-align:center}
.brand{display:flex;align-items:center;justify-content:center;gap:.85rem;margin-bottom:1rem}
.mark{width:2.5rem;height:2.5rem;border-radius:12px;display:grid;place-items:center;font-weight:700;color:#fff;
background:linear-gradient(135deg,#1e30f3,#2a1fb8 55%,var(--hot));box-shadow:0 0 24px rgba(59,199,255,.35)}
.brand-name{font-weight:700;letter-spacing:.08em;text-transform:uppercase;font-size:1.3rem;
background:linear-gradient(90deg,var(--ice),var(--accent) 40%,#4f5dff 70%,var(--hot));-webkit-background-clip:text;background-clip:text;color:transparent}
.badge{display:inline-block;margin-bottom:1.35rem;padding:.4rem 1rem;border-radius:999px;font:600 .72rem/1.2 sans-serif;letter-spacing:.12em;text-transform:uppercase;color:#ffd0e8;background:rgba(226,30,128,.14);border:1px solid rgba(226,30,128,.35)}
h1{margin:0 0 1rem;font-size:clamp(1.3rem,3.5vw,1.7rem);line-height:1.25}p{margin:0 0 1rem;color:var(--muted)}
.host{margin:1rem 0 1.35rem;padding:.65rem .9rem;border-radius:10px;background:rgba(59,199,255,.12);border:1px solid rgba(59,199,255,.28);color:var(--accent);font:500 .88rem/1.4 ui-monospace,Menlo,Consolas,monospace;word-break:break-all}
.callout{text-align:left;margin:1.4rem 0 1.6rem;padding:1rem 1.15rem;border-radius:12px;background:rgba(16,19,43,.92);border:1px solid rgba(183,189,214,.14);border-left:3px solid var(--accent)}
.callout h2{margin:0 0 .4rem;font-size:1.02rem}.callout p{margin:0;color:var(--faint);font-size:.92rem}
hr{border:0;border-top:1px solid rgba(183,189,214,.14);margin:1.6rem 0 1rem}
footer{text-align:center;color:var(--faint);font-size:.86rem}footer strong{display:block;color:var(--muted);margin-bottom:.15rem}
</style></head>
<body><main class="wrap"><div class="center">
<div class="brand"><div class="mark">A</div><div class="brand-name">Ar-Net</div></div>
<div class="badge">Komunikat bezpieczeństwa sieciowego</div>
<h1>Dostęp do wybranej strony internetowej został zablokowany</h1>
<p>Próba połączenia została zablokowana zgodnie z Polityką Bezpieczeństwa Informacji oraz zasadami korzystania z sieci teleinformatycznej obowiązującymi w&nbsp;<strong style="color:var(--ink)">Ar-Net</strong>.</p>
<p>Wybrana strona lub usługa znajduje się na liście ograniczeń stosowanych w celu ochrony danych służbowych oraz zapewnienia bezpieczeństwa infrastruktury IT.</p>
<div class="host" id="blocked-host">Ar-Net</div></div>
<aside class="callout"><h2>Potrzebujesz dostępu do celów służbowych?</h2>
<p>Jeśli dostęp jest niezbędny do wykonywania obowiązków służbowych, skontaktuj się z&nbsp;Administratorem Systemów Informatycznych Ar-Net w celu weryfikacji zgłoszenia.</p></aside>
<hr><footer><strong>Ar-Net</strong>Administrator Systemów Informatycznych</footer></main>
</body></html>
""";

    private readonly object _gate = new();
    private readonly List<(TcpListener listener, Task loop)> _listeners = new();
    private CancellationTokenSource? _cts;
    private string _html = DefaultHtml;
    private string _bindIp = "";
    private bool _enabled;
    private bool _httpOk;
    private bool _httpsOk;
    private readonly ILogger _log;
    private BlockTlsAuthority? _tls;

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
            if (_enabled && _httpOk && _httpsOk && bindIpv4 == _bindIp)
                return;
            _bindIp = bindIpv4;
            StartLocked(bindIpv4);
            _enabled = _httpOk || _httpsOk;
        }
    }

    private void StartLocked(string bindIpv4)
    {
        StopLocked();
        _tls = BlockTlsAuthority.GetOrCreate(_log);
        _cts = new CancellationTokenSource();
        var ct = _cts.Token;

        _httpOk = TryStartPort(bindIpv4, 80, tls: false, ct);
        _httpsOk = TryStartPort(bindIpv4, 443, tls: true, ct);
        if (_httpOk || _httpsOk)
            EnsureFirewallRules();
    }

    private bool TryStartPort(string bindIpv4, int port, bool tls, CancellationToken ct)
    {
        // Bind every candidate (LAN + IPv4/IPv6 loopback). Returning on the first
        // success left ::1 hosts pins without a listener, so AAAA still reached the web.
        var any = false;
        foreach (var ep in BindEndpoints(bindIpv4, port))
        {
            try
            {
                var listener = new TcpListener(ep);
                listener.Server.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                if (ep.AddressFamily == AddressFamily.InterNetworkV6)
                    listener.Server.DualMode = false;
                listener.Start();
                var loop = Task.Run(() => AcceptLoop(listener, tls, ct), ct);
                _listeners.Add((listener, loop));
                _log.LogInformation(
                    "BlockPageServer listening on {Endpoint} ({Mode}, sink {Sink})",
                    ep, tls ? "HTTPS" : "HTTP", bindIpv4);
                any = true;
            }
            catch (Exception ex)
            {
                _log.LogWarning(ex, "BlockPageServer: cannot bind {Endpoint} ({Mode})", ep, tls ? "HTTPS" : "HTTP");
            }
        }
        return any;
    }

    private static IEnumerable<IPEndPoint> BindEndpoints(string bindIpv4, int port)
    {
        if (IPAddress.TryParse(bindIpv4, out var ip) && !IPAddress.IsLoopback(ip))
            yield return new IPEndPoint(ip, port);
        yield return new IPEndPoint(IPAddress.Any, port);
        yield return new IPEndPoint(IPAddress.Loopback, port);
        yield return new IPEndPoint(IPAddress.IPv6Loopback, port);
    }

    private void StopLocked()
    {
        try { _cts?.Cancel(); } catch { /* ignore */ }
        foreach (var (listener, _) in _listeners)
        {
            try { listener.Stop(); } catch { /* ignore */ }
        }
        _listeners.Clear();
        _cts = null;
        _httpOk = false;
        _httpsOk = false;
    }

    private async Task AcceptLoop(TcpListener listener, bool tls, CancellationToken ct)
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
            _ = Task.Run(() => Serve(client, tls), CancellationToken.None);
        }
    }

    private void Serve(TcpClient client, bool tls)
    {
        using (client)
        {
            try
            {
                client.ReceiveTimeout = 8000;
                client.SendTimeout = 8000;
                using var net = client.GetStream();
                Stream stream = net;
                SslStream? ssl = null;
                if (tls)
                {
                    ssl = new SslStream(net, leaveInnerStreamOpen: false);
                    var auth = new SslServerAuthenticationOptions
                    {
                        // Prefer HTTP/1.1 (our response writer is h1-only) but do not hard-fail ALPN.
                        ApplicationProtocols = new List<SslApplicationProtocol> { SslApplicationProtocol.Http11 },
                        EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                        CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                        ClientCertificateRequired = false,
                        ServerCertificateSelectionCallback = (_, hostName) =>
                            (_tls ?? BlockTlsAuthority.GetOrCreate(_log)).GetLeaf(hostName),
                    };
                    try
                    {
                        ssl.AuthenticateAsServerAsync(auth).GetAwaiter().GetResult();
                    }
                    catch (AuthenticationException)
                    {
                        // Retry without ALPN restriction (some clients abort when only h1 is offered).
                        ssl.Dispose();
                        ssl = new SslStream(net, leaveInnerStreamOpen: false);
                        auth.ApplicationProtocols = null;
                        ssl.AuthenticateAsServerAsync(auth).GetAwaiter().GetResult();
                    }
                    stream = ssl;
                }

                using (ssl)
                {
                    var req = ReadHttpRequest(stream, tls);
                    if (req is null) return;
                    WriteBlockPage(stream, req, tls);
                    var host = req.Host;
                    if (host.Contains(':')) host = host.Split(':')[0];
                    if (string.IsNullOrWhiteSpace(host)) host = "blocked";
                    BlockViolationLog.Record("website", host, tls ? "https block page" : "http block page", req.Url);
                }
            }
            catch (Exception ex)
            {
                _log.LogDebug(ex, "BlockPageServer serve ({Mode})", tls ? "HTTPS" : "HTTP");
            }
        }
    }

    private void WriteBlockPage(Stream stream, HttpReq req, bool tls)
    {
        string html;
        lock (_gate) html = _html;
        var host = req.Host;
        if (host.Contains(':')) host = host.Split(':')[0];
        var scheme = tls ? "https" : "http";
        var url = string.IsNullOrEmpty(req.Url)
            ? (string.IsNullOrEmpty(host) ? "" : scheme + "://" + host + "/")
            : req.Url.StartsWith("http", StringComparison.OrdinalIgnoreCase)
                ? req.Url
                : scheme + "://" + (string.IsNullOrEmpty(host) ? "blocked" : host) + req.Url;

        html = html.Replace("{{host}}", WebUtility.HtmlEncode(host), StringComparison.OrdinalIgnoreCase)
                   .Replace("{{url}}", WebUtility.HtmlEncode(url), StringComparison.OrdinalIgnoreCase);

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

    private sealed record HttpReq(string Host, string Url);

    private static HttpReq? ReadHttpRequest(Stream stream, bool tls)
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
        var scheme = tls ? "https://" : "http://";
        var url = string.IsNullOrEmpty(host) ? path : scheme + host + path;
        return new HttpReq(host, url);
    }

    private void EnsureFirewallRules()
    {
        foreach (var (name, port) in new[]
        {
            ("ArNet Block Page HTTP", 80),
            ("ArNet Block Page HTTPS", 443),
        })
        {
            try
            {
                var psi = new ProcessStartInfo
                {
                    FileName = "netsh",
                    Arguments =
                        "advfirewall firewall add rule name=\"" + name +
                        "\" dir=in action=allow protocol=TCP localport=" + port + " profile=any",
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
                _log.LogDebug(ex, "BlockPageServer: firewall rule {Name}", name);
            }
        }
    }

    public void Dispose()
    {
        lock (_gate) StopLocked();
    }
}
