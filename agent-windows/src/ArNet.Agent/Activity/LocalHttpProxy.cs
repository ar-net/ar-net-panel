using System.Net;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Text;
using System.Text.RegularExpressions;

namespace ArNet.Agent.Activity;

/// <summary>
/// Minimal local HTTP proxy (127.0.0.1:3128) used with PAC. Serves the block page for
/// denied hosts and tunnels CONNECT only for allowlisted destinations when deny-default is on.
/// </summary>
[SupportedOSPlatform("windows")]
public static class LocalHttpProxy
{
    public const int ListenPort = 3128;
    private const string ListenHost = "127.0.0.1";

    private static readonly object Gate = new();
    private static TcpListener? _listener;
    private static CancellationTokenSource? _cts;
    private static Task? _acceptLoop;
    private static bool _enabled;
    private static bool _denyDefault;
    private static HashSet<string> _extraAllow = new(StringComparer.OrdinalIgnoreCase);
    private static string _blockHtml = BlockPageServer.DefaultHtml;
    private static BlockMatcher _matcher = new();
    private static ILogger _log = Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance;

    public static void Apply(
        bool enabled,
        bool denyDefault,
        IEnumerable<string> webAllowList,
        string? blockPageHtml,
        BlockMatcher matcher,
        ILogger log)
    {
        lock (Gate)
        {
            _enabled = enabled;
            _denyDefault = denyDefault;
            _extraAllow = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var a in webAllowList ?? Array.Empty<string>())
            {
                var h = BlockMatcher.NormalizeHost(a);
                if (h.Length > 0) _extraAllow.Add(h);
            }
            _blockHtml = string.IsNullOrWhiteSpace(blockPageHtml) ? BlockPageServer.DefaultHtml : blockPageHtml.Trim();
            if (_blockHtml.Length > 100_000) _blockHtml = _blockHtml[..100_000];
            _matcher = matcher;
            _log = log;

            if (!enabled)
            {
                StopLocked();
                return;
            }

            if (_listener is { Server.IsBound: true }) return;
            StopLocked();
            try
            {
                _cts = new CancellationTokenSource();
                _listener = new TcpListener(IPAddress.Parse(ListenHost), ListenPort);
                _listener.Start();
                var ct = _cts.Token;
                _acceptLoop = Task.Run(() => AcceptLoopAsync(ct), ct);
                log.LogInformation("LocalHttpProxy: listening on {Host}:{Port} (deny_default={Deny})",
                    ListenHost, ListenPort, denyDefault);
            }
            catch (Exception ex)
            {
                log.LogWarning(ex, "LocalHttpProxy: failed to bind {Host}:{Port}", ListenHost, ListenPort);
                StopLocked();
            }
        }
    }

    public static void Stop(ILogger? log = null)
    {
        lock (Gate) StopLocked();
        log?.LogInformation("LocalHttpProxy: stopped");
    }

    private static void StopLocked()
    {
        try { _cts?.Cancel(); } catch { /* ignore */ }
        try { _listener?.Stop(); } catch { /* ignore */ }
        _listener = null;
        _cts = null;
        _acceptLoop = null;
    }

    private static async Task AcceptLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            TcpListener? l;
            lock (Gate) l = _listener;
            if (l is null) break;
            try
            {
                var client = await l.AcceptTcpClientAsync(ct).ConfigureAwait(false);
                _ = Task.Run(() => HandleClientAsync(client, ct), ct);
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex)
            {
                _log.LogDebug(ex, "LocalHttpProxy: accept failed");
                await Task.Delay(200, ct).ConfigureAwait(false);
            }
        }
    }

    private static async Task HandleClientAsync(TcpClient client, CancellationToken ct)
    {
        using (client)
        {
            client.ReceiveTimeout = 30_000;
            client.SendTimeout = 30_000;
            try
            {
                using var stream = client.GetStream();
                var headerBytes = await ReadHeadersAsync(stream, ct).ConfigureAwait(false);
                if (headerBytes.Count == 0) return;
                var headerText = Encoding.ASCII.GetString(headerBytes.ToArray());
                var first = headerText.Split("\r\n", StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? "";
                var m = Regex.Match(first, @"^(?<method>\S+)\s+(?<target>\S+)\s+HTTP/", RegexOptions.IgnoreCase);
                if (!m.Success) return;
                var method = m.Groups["method"].Value.ToUpperInvariant();
                var target = m.Groups["target"].Value;

                if (method == "CONNECT")
                {
                    await HandleConnectAsync(stream, target, ct).ConfigureAwait(false);
                    return;
                }

                var host = HostFromRequest(headerText, target);
                if (ShouldDeny(host))
                {
                    await WriteBlockPageAsync(stream, host, ct).ConfigureAwait(false);
                    BlockViolationLog.Record("website", host, "HTTP proxy block page");
                    return;
                }

                await WritePlainAsync(stream,
                    "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" +
                    "Direct HTTP forwarding is not supported — use HTTPS (CONNECT) or DIRECT for allowed sites.\r\n",
                    ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _log.LogDebug(ex, "LocalHttpProxy: client handler failed");
            }
        }
    }

    private static async Task HandleConnectAsync(NetworkStream clientStream, string target, CancellationToken ct)
    {
        var host = target;
        var port = 443;
        var colon = target.LastIndexOf(':');
        if (colon > 0 && int.TryParse(target[(colon + 1)..], out var p) && p is > 0 and <= 65535)
        {
            host = target[..colon];
            port = p;
        }
        host = host.Trim(']', '[');

        if (ShouldDeny(host))
        {
            await WritePlainAsync(clientStream,
                "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nBlocked by Ar-Net policy.\r\n",
                ct).ConfigureAwait(false);
            BlockViolationLog.Record("website", host, "HTTP proxy CONNECT denied");
            return;
        }

        try
        {
            using var remote = new TcpClient();
            await remote.ConnectAsync(host, port, ct).ConfigureAwait(false);
            await WritePlainAsync(clientStream, "HTTP/1.1 200 Connection Established\r\n\r\n", ct).ConfigureAwait(false);
            using var remoteStream = remote.GetStream();
            await PipeAsync(clientStream, remoteStream, ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _log.LogDebug(ex, "LocalHttpProxy: CONNECT to {Host}:{Port} failed", host, port);
            await WritePlainAsync(clientStream,
                "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n", ct).ConfigureAwait(false);
        }
    }

    private static bool ShouldDeny(string host)
    {
        if (string.IsNullOrWhiteSpace(host)) return true;
        var h = BlockMatcher.NormalizeHost(host);
        if (h.Length == 0) h = host.Trim().ToLowerInvariant();
        if (IsBypassHost(h)) return false;
        lock (Gate)
        {
            if (_extraAllow.Contains(h)) return false;
            foreach (var a in _extraAllow)
            {
                if (h.Equals(a, StringComparison.OrdinalIgnoreCase)
                    || h.EndsWith("." + a, StringComparison.OrdinalIgnoreCase))
                    return false;
            }
            if (_denyDefault)
                return !_matcher.IsAllowed(h);
            return _matcher.IsBlocked(h);
        }
    }

    private static bool IsBypassHost(string host) =>
        host.Equals("localhost", StringComparison.OrdinalIgnoreCase)
        || host.Equals("127.0.0.1", StringComparison.OrdinalIgnoreCase)
        || host.EndsWith(".local", StringComparison.OrdinalIgnoreCase);

    private static string HostFromRequest(string headers, string target)
    {
        foreach (var line in headers.Split("\r\n", StringSplitOptions.RemoveEmptyEntries).Skip(1))
        {
            if (line.StartsWith("Host:", StringComparison.OrdinalIgnoreCase))
                return BlockMatcher.NormalizeHost(line[5..].Trim());
        }
        if (target.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                var u = new Uri(target);
                return BlockMatcher.NormalizeHost(u.Host);
            }
            catch { /* ignore */ }
        }
        return BlockMatcher.NormalizeHost(target);
    }

    private static async Task WriteBlockPageAsync(NetworkStream stream, string host, CancellationToken ct)
    {
        var body = _blockHtml
            .Replace("{{host}}", WebUtility.HtmlEncode(host), StringComparison.OrdinalIgnoreCase)
            .Replace("{{url}}", WebUtility.HtmlEncode("http://" + host + "/"), StringComparison.OrdinalIgnoreCase);
        var bytes = Encoding.UTF8.GetBytes(body);
        var hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nConnection: close\r\nContent-Length: " +
                  bytes.Length + "\r\n\r\n";
        await WritePlainAsync(stream, hdr, ct).ConfigureAwait(false);
        await stream.WriteAsync(bytes, ct).ConfigureAwait(false);
    }

    private static async Task WritePlainAsync(NetworkStream stream, string text, CancellationToken ct)
    {
        var buf = Encoding.ASCII.GetBytes(text);
        await stream.WriteAsync(buf, ct).ConfigureAwait(false);
    }

    private static async Task<List<byte>> ReadHeadersAsync(NetworkStream stream, CancellationToken ct)
    {
        var buf = new List<byte>(4096);
        var scratch = new byte[1];
        var matched = 0;
        while (buf.Count < 16_384)
        {
            var n = await stream.ReadAsync(scratch, ct).ConfigureAwait(false);
            if (n == 0) break;
            buf.Add(scratch[0]);
            if (matched == 0 && scratch[0] == '\r') matched = 1;
            else if (matched == 1 && scratch[0] == '\n') matched = 2;
            else if (matched == 2 && scratch[0] == '\r') matched = 3;
            else if (matched == 3 && scratch[0] == '\n') break;
            else matched = 0;
        }
        return buf;
    }

    private static async Task PipeAsync(NetworkStream a, NetworkStream b, CancellationToken ct)
    {
        var t1 = CopyStreamAsync(a, b, ct);
        var t2 = CopyStreamAsync(b, a, ct);
        await Task.WhenAny(t1, t2).ConfigureAwait(false);
    }

    private static async Task CopyStreamAsync(Stream src, Stream dst, CancellationToken ct)
    {
        var buf = new byte[8192];
        try
        {
            while (!ct.IsCancellationRequested)
            {
                var n = await src.ReadAsync(buf, ct).ConfigureAwait(false);
                if (n == 0) break;
                await dst.WriteAsync(buf.AsMemory(0, n), ct).ConfigureAwait(false);
            }
        }
        catch { /* tunnel closed */ }
    }
}