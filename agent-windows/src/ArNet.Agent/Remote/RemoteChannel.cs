using System.Buffers.Binary;
using System.Net.WebSockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using ArNet.Agent.Api;

namespace ArNet.Agent.Remote;

/// <summary>
/// Persistent agent↔panel tunnel for one remote session (like a KVM console socket): frames go up and
/// input comes down over a single long-lived TLS connection instead of one HTTP request per frame.
/// Callers fall back to the HTTP endpoints whenever <see cref="Connected"/> is false.
/// </summary>
internal sealed class RemoteChannel : IAsyncDisposable
{
    private readonly AgentApiClient _client;
    private readonly string _sessionId;
    private readonly string _token;
    private readonly bool _useRelay;
    private readonly ILogger _log;
    private readonly SemaphoreSlim _send = new(1, 1);
    private ClientWebSocket? _ws;
    private CancellationTokenSource? _recvCts;
    private Task? _recv;
    private int _failures;
    private DateTime _nextAttempt = DateTime.MinValue;

    public RemoteChannel(AgentApiClient client, string sessionId, string token, ILogger log, bool useRelay = false)
    {
        _client = client; _sessionId = sessionId; _token = token; _useRelay = useRelay; _log = log;
    }

    public bool Connected => _ws?.State == WebSocketState.Open;

    /// <summary>Set when the panel ends the session over the tunnel.</summary>
    public bool Ended { get; private set; }

    /// <summary>Input sink; swapped when the helper is respawned.</summary>
    public Action<RemoteInputEvent>? OnInput { get; set; }

    public async Task<bool> EnsureConnectedAsync(CancellationToken ct)
    {
        if (Connected) return true;
        if (Ended || DateTime.UtcNow < _nextAttempt) return false;
        await CloseSocketAsync().ConfigureAwait(false);
        try
        {
            using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            connectCts.CancelAfter(TimeSpan.FromSeconds(8));
            var ws = await _client.ConnectRemoteWsAsync(_sessionId, _token, _useRelay, connectCts.Token).ConfigureAwait(false);
            _ws = ws;
            _recvCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            _recv = Task.Run(() => ReceiveLoopAsync(ws, _recvCts.Token));
            if (_failures > 0) _log.LogInformation("Remote tunnel reconnected after {N} failures", _failures);
            _failures = 0;
            return true;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception ex)
        {
            _failures++;
            _nextAttempt = DateTime.UtcNow + TimeSpan.FromSeconds(Math.Min(30, 1 << Math.Min(_failures, 5)));
            _log.LogWarning("Remote tunnel unavailable ({Msg}); using HTTP fallback, retry #{N}", ex.Message, _failures);
            return false;
        }
    }

    public async Task<bool> SendFrameAsync(byte[] jpeg, int width, int height, CancellationToken ct)
    {
        var msg = new byte[5 + jpeg.Length];
        msg[0] = (byte)'F';
        BinaryPrimitives.WriteUInt16BigEndian(msg.AsSpan(1), (ushort)Math.Clamp(width, 0, ushort.MaxValue));
        BinaryPrimitives.WriteUInt16BigEndian(msg.AsSpan(3), (ushort)Math.Clamp(height, 0, ushort.MaxValue));
        jpeg.CopyTo(msg, 5);
        return await SendAsync(msg, WebSocketMessageType.Binary, ct).ConfigureAwait(false);
    }

    public Task<bool> SendStateAsync(string? desktop, bool secureDesktop, string? phase, CancellationToken ct)
    {
        var json = JsonSerializer.SerializeToUtf8Bytes(new { t = "state", desktop = desktop ?? "", secure_desktop = secureDesktop, phase = phase ?? "" });
        return SendAsync(json, WebSocketMessageType.Text, ct);
    }

    private async Task<bool> SendAsync(byte[] data, WebSocketMessageType type, CancellationToken ct)
    {
        var ws = _ws;
        if (ws == null || ws.State != WebSocketState.Open) return false;
        await _send.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            using var sendCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            sendCts.CancelAfter(TimeSpan.FromSeconds(10));
            await ws.SendAsync(data, type, endOfMessage: true, sendCts.Token).ConfigureAwait(false);
            return true;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception ex)
        {
            _log.LogWarning("Remote tunnel send failed ({Msg}); switching to HTTP fallback", ex.Message);
            ws.Abort();
            return false;
        }
        finally { _send.Release(); }
    }

    private async Task ReceiveLoopAsync(ClientWebSocket ws, CancellationToken ct)
    {
        var buf = new byte[64 * 1024];
        using var msg = new MemoryStream();
        try
        {
            while (!ct.IsCancellationRequested && ws.State == WebSocketState.Open)
            {
                var r = await ws.ReceiveAsync(buf, ct).ConfigureAwait(false);
                if (r.MessageType == WebSocketMessageType.Close) break;
                msg.Write(buf, 0, r.Count);
                if (!r.EndOfMessage) continue;
                if (r.MessageType == WebSocketMessageType.Text) Dispatch(msg.ToArray());
                msg.SetLength(0);
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) { _log.LogDebug("Remote tunnel receive ended ({Msg})", ex.Message); }
    }

    private void Dispatch(byte[] json)
    {
        try
        {
            var m = JsonSerializer.Deserialize<TunnelMessage>(json);
            if (m == null) return;
            if (m.T == "end") { Ended = true; return; }
            if (m.T == "input" && m.Events is { Count: > 0 })
            {
                var sink = OnInput;
                if (sink == null) return;
                foreach (var e in m.Events) sink(e);
            }
        }
        catch (Exception ex) { _log.LogDebug("Bad tunnel message ({Msg}): {Json}", ex.Message, Encoding.UTF8.GetString(json, 0, Math.Min(json.Length, 120))); }
    }

    private async Task CloseSocketAsync()
    {
        var ws = _ws;
        _ws = null;
        try { _recvCts?.Cancel(); } catch { /* ignore */ }
        if (ws != null)
        {
            try
            {
                if (ws.State == WebSocketState.Open)
                {
                    using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
                    await ws.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, "bye", cts.Token).ConfigureAwait(false);
                }
            }
            catch { /* ignore */ }
            ws.Dispose();
        }
        if (_recv != null) { try { await _recv.ConfigureAwait(false); } catch { /* ignore */ } }
        _recv = null;
        _recvCts?.Dispose();
        _recvCts = null;
    }

    public async ValueTask DisposeAsync()
    {
        await CloseSocketAsync().ConfigureAwait(false);
        _send.Dispose();
    }

    private sealed class TunnelMessage
    {
        [JsonPropertyName("t")] public string T { get; set; } = "";
        [JsonPropertyName("events")] public List<RemoteInputEvent>? Events { get; set; }
    }
}
