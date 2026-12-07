using System.Net.WebSockets;
using System.Text;
using System.Text.Json;
using ArNet.Agent.Api;

namespace ArNet.Agent.Remote;

/// <summary>
/// Optional persistent Cloud Relay dial-out (agent → panel). Panel may push attach messages;
/// remote_desktop commands still carry session_id/token when the operator starts a session.
/// </summary>
internal static class RelayDialout
{
    private static int _running;
    private static ClientWebSocket? _ws;

    public static void MaybeStart(AgentApiClient client, bool relayRecommended, ILogger log, CancellationToken ct)
    {
        if (!relayRecommended || Interlocked.CompareExchange(ref _running, 1, 0) != 0)
            return;
        _ = Task.Run(async () =>
        {
            try { await RunAsync(client, log, ct).ConfigureAwait(false); }
            finally { Interlocked.Exchange(ref _running, 0); }
        }, CancellationToken.None);
    }

    private static async Task RunAsync(AgentApiClient client, ILogger log, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            ClientWebSocket? ws = null;
            try
            {
                using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                connectCts.CancelAfter(TimeSpan.FromSeconds(12));
                ws = await client.ConnectRelayPersistentAsync(connectCts.Token).ConfigureAwait(false);
                _ws = ws;
                log.LogDebug("Cloud Relay persistent dial-out connected");
                await ReceiveLoopAsync(ws, log, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
            catch (Exception ex)
            {
                log.LogDebug("Cloud Relay dial-out paused ({Msg})", ex.Message);
            }
            finally
            {
                if (ReferenceEquals(_ws, ws)) _ws = null;
                if (ws != null)
                {
                    try { ws.Dispose(); } catch { /* ignore */ }
                }
            }
            try { await Task.Delay(TimeSpan.FromSeconds(30), ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }
        }
    }

    private static async Task ReceiveLoopAsync(ClientWebSocket ws, ILogger log, CancellationToken ct)
    {
        var buf = new byte[8 * 1024];
        using var msg = new MemoryStream();
        while (!ct.IsCancellationRequested && ws.State == WebSocketState.Open)
        {
            var r = await ws.ReceiveAsync(buf, ct).ConfigureAwait(false);
            if (r.MessageType == WebSocketMessageType.Close) break;
            msg.Write(buf, 0, r.Count);
            if (!r.EndOfMessage) continue;
            if (r.MessageType == WebSocketMessageType.Text)
                HandlePanelMessage(msg.ToArray(), log);
            msg.SetLength(0);
        }
    }

    private static void HandlePanelMessage(byte[] json, ILogger log)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            var t = doc.RootElement.TryGetProperty("t", out var tp) ? tp.GetString() : null;
            if (t == "attach")
                log.LogInformation("Cloud Relay attach hint (session will run via remote_desktop command)");
        }
        catch { /* ignore */ }
    }
}