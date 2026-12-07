using System.Collections.Concurrent;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Runtime.Versioning;

namespace ArNet.Agent.Tray;

/// <summary>
/// Named-pipe hub for <c>ArNetAgentTray</c> (Session 0 service ↔ interactive tray).
/// Pipe: <c>ArNetAgentTray</c>.
/// </summary>
[SupportedOSPlatform("windows")]
public static class TrayHub
{
    public const string PipeName = "ArNetAgentTray";

    private static readonly ConcurrentQueue<object> Events = new();
    private static readonly object Gate = new();
    private static CancellationTokenSource? _cts;
    private static Task? _loop;
    private static ILogger? _log;

    public static string Version { get; set; } = AgentInfo.Version;
    public static string StatusText { get; set; } = "Aktywny";
    public static string NoticeText { get; set; } =
        "Ta stacja jest monitorowana przez Ar-Net Control Panel. Aktywność, WWW, aplikacje, USB i zdalny dostęp mogą być rejestrowane.";
    public static bool ShowTray { get; set; } = true;
    public static bool ShowNotice { get; set; } = true;
    public static bool AllowMute { get; set; }
    public static bool ShowBlockToasts { get; set; } = true;
    public static bool ShowRemoteBalloon { get; set; } = true;

    public static void Start(ILogger log)
    {
        if (!OperatingSystem.IsWindows()) return;
        lock (Gate)
        {
            if (_loop != null) return;
            _log = log;
            _cts = new CancellationTokenSource();
            _loop = Task.Run(() => AcceptLoop(_cts.Token));
            log.LogInformation("TrayHub listening on pipe {Pipe}", PipeName);
        }
    }

    public static void Stop()
    {
        try { _cts?.Cancel(); } catch { /* ignore */ }
        _cts = null;
        _loop = null;
    }

    public static void Publish(string kind, string text, string? id = null, bool requireAck = false, string? title = null)
    {
        if (string.IsNullOrWhiteSpace(text)) return;
        var ev = new Dictionary<string, object?>
        {
            ["kind"] = kind,
            ["text"] = text.Trim(),
            ["id"] = id,
            ["require_ack"] = requireAck,
            ["at"] = DateTimeOffset.UtcNow.ToString("o"),
        };
        if (!string.IsNullOrWhiteSpace(title))
            ev["title"] = title.Trim();
        Events.Enqueue(ev);
        while (Events.Count > 50 && Events.TryDequeue(out _)) { /* cap */ }
    }

    /// <summary>
    /// Shows a tray balloon notification by publishing a 'balloon' event to the tray app.
    /// Returns false if tray is not running.
    /// </summary>
    public static bool ShowBalloon(string title, string body)
    {
        if (!ShowTray) return false;
        Publish("balloon", body, id: null, requireAck: false, title: string.IsNullOrWhiteSpace(title) ? "Ar-Net Agent" : title);
        return true;
    }

    public static void ApplyPolicy(JsonElement o)
    {
        if (o.TryGetProperty("show_tray", out var st) && st.ValueKind == JsonValueKind.False)
            ShowTray = false;
        else if (o.TryGetProperty("show_tray", out _))
            ShowTray = true;
        if (o.TryGetProperty("show_monitoring_notice", out var sn))
            ShowNotice = sn.ValueKind != JsonValueKind.False;
        if (o.TryGetProperty("notice_text_pl", out var nt) && nt.ValueKind == JsonValueKind.String)
        {
            var t = nt.GetString() ?? "";
            if (t.Length > 0) NoticeText = t;
        }
        if (o.TryGetProperty("allow_mute_notice", out var am))
            AllowMute = am.ValueKind == JsonValueKind.True;
        if (o.TryGetProperty("show_block_toasts", out var sb))
            ShowBlockToasts = sb.ValueKind != JsonValueKind.False;
        if (o.TryGetProperty("show_remote_balloon", out var rb))
            ShowRemoteBalloon = rb.ValueKind != JsonValueKind.False;
    }

    private static async Task AcceptLoop(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            NamedPipeServerStream? pipe = null;
            try
            {
                pipe = CreatePipe();
                await pipe.WaitForConnectionAsync(ct).ConfigureAwait(false);
                using var reader = new StreamReader(pipe, Encoding.UTF8, leaveOpen: true);
                var line = await reader.ReadLineAsync(ct).ConfigureAwait(false);
                if (string.IsNullOrWhiteSpace(line)) { pipe.Dispose(); continue; }
                using var doc = JsonDocument.Parse(line);
                var op = doc.RootElement.TryGetProperty("op", out var opEl) ? opEl.GetString() ?? "" : "";
                if (op == "ack")
                {
                    var id = doc.RootElement.TryGetProperty("id", out var idEl) ? idEl.GetString() ?? "" : "";
                    var windowsAccount = doc.RootElement.TryGetProperty("windows_account", out var waEl)
                        ? waEl.GetString()
                        : null;
                    if (id.Length > 0)
                        TrayAckStore.PendingAcks.Enqueue(new TrayAckEntry(id, windowsAccount));
                    var ok = Encoding.UTF8.GetBytes("{\"ok\":true}\n");
                    await pipe.WriteAsync(ok, ct).ConfigureAwait(false);
                }
                else
                {
                    var events = new List<object>();
                    while (events.Count < 20 && Events.TryDequeue(out var ev))
                        events.Add(ev);
                    var payload = JsonSerializer.Serialize(new
                    {
                        version = Version,
                        status = StatusText,
                        notice = NoticeText,
                        show_tray = ShowTray,
                        show_notice = ShowNotice && ShowTray,
                        allow_mute = AllowMute,
                        show_block_toasts = ShowBlockToasts,
                        show_remote_balloon = ShowRemoteBalloon,
                        events,
                    });
                    var bytes = Encoding.UTF8.GetBytes(payload + "\n");
                    await pipe.WriteAsync(bytes, ct).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex)
            {
                _log?.LogDebug(ex, "TrayHub accept");
                await Task.Delay(500, ct).ConfigureAwait(false);
            }
            finally
            {
                try { pipe?.Dispose(); } catch { /* ignore */ }
            }
        }
    }

    private static NamedPipeServerStream CreatePipe()
    {
        var sec = new PipeSecurity();
        sec.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            PipeAccessRights.FullControl, AccessControlType.Allow));
        sec.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            PipeAccessRights.FullControl, AccessControlType.Allow));
        sec.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.InteractiveSid, null),
            PipeAccessRights.ReadWrite, AccessControlType.Allow));
        sec.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
            PipeAccessRights.ReadWrite, AccessControlType.Allow));
        return NamedPipeServerStreamAcl.Create(
            PipeName, PipeDirection.InOut, 4, PipeTransmissionMode.Byte, PipeOptions.Asynchronous,
            0, 0, sec);
    }
}

public readonly record struct TrayAckEntry(string BroadcastId, string? WindowsAccount);

public static class TrayAckStore
{
    public static readonly ConcurrentQueue<TrayAckEntry> PendingAcks = new();
}
