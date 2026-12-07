using System.Runtime.InteropServices;
using System.Text.Json;
using ArNet.Agent.Api;
using Microsoft.Extensions.Logging;

namespace ArNet.Agent.Remote;

/// <summary>
/// Mid-session remote_control actions: BlockInput toggle and file fetch/push.
/// </summary>
public static class RemoteControl
{
    private static int _blockDepth;

    public static async Task<(bool ok, string log)> RunAsync(AgentApiClient client, JsonElement payload, ILogger log, CancellationToken ct)
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            return (false, "remote_control is Windows-only");

        var action = payload.TryGetProperty("action", out var a) ? a.GetString() ?? "" : "";
        return action switch
        {
            "block_input" => SetBlockInput(true, log),
            "unblock_input" => SetBlockInput(false, log),
            "set_monitor" => SetMonitor(payload, log),
            "set_mask" => SetMask(payload, clear: false, log),
            "clear_mask" => SetMask(payload, clear: true, log),
            "fetch_file" => await FetchFileAsync(client, payload, log, ct).ConfigureAwait(false),
            "push_file" => await PushFileAsync(client, payload, log, ct).ConfigureAwait(false),
            _ => (false, "unknown remote_control action: " + action),
        };
    }

    /// <summary>Selected monitor index (0 = virtual desktop / all). Consumed by DesktopSession / helper.</summary>
    public static int PreferredMonitorIndex { get; private set; }

    public static void SetMonitorIndexBootstrap(int idx) => PreferredMonitorIndex = Math.Clamp(idx, 0, 15);

    /// <summary>Normalized screen mask rectangle (0..1) or null when cleared.</summary>
    public static (double x, double y, double w, double h)? ScreenMask { get; private set; }

    private static (bool ok, string log) SetMonitor(JsonElement payload, ILogger log)
    {
        var idx = payload.TryGetProperty("monitor_index", out var m) && m.TryGetInt32(out var i) ? Math.Clamp(i, 0, 15) : 0;
        PreferredMonitorIndex = idx;
        log.LogInformation("Remote: preferred monitor_index={Idx}", idx);
        return (true, "monitor_index=" + idx);
    }

    private static (bool ok, string log) SetMask(JsonElement payload, bool clear, ILogger log)
    {
        if (clear)
        {
            ScreenMask = null;
            log.LogInformation("Remote: screen mask cleared");
            return (true, "mask cleared");
        }
        if (!payload.TryGetProperty("mask", out var mask) || mask.ValueKind != JsonValueKind.Object)
            return (false, "mask object required");
        double X(string k) => mask.TryGetProperty(k, out var v) && v.TryGetDouble(out var d) ? Math.Clamp(d, 0, 1) : 0;
        var rect = (X("x"), X("y"), X("w"), X("h"));
        if (rect.Item3 <= 0 || rect.Item4 <= 0)
            return (false, "mask w/h must be > 0");
        ScreenMask = rect;
        log.LogInformation("Remote: screen mask set {X},{Y} {W}x{H}", rect.Item1, rect.Item2, rect.Item3, rect.Item4);
        return (true, "mask set");
    }

    public static (bool ok, string log) SetBlockInput(bool block, ILogger log)
    {
        try
        {
            if (block)
            {
                if (!BlockInput(true))
                    return (false, "BlockInput(true) failed (need interactive desktop / SeTcbPrivilege)");
                Interlocked.Increment(ref _blockDepth);
                log.LogInformation("Remote: local input blocked (BlockInput)");
                return (true, "block_input on");
            }
            if (Interlocked.Decrement(ref _blockDepth) <= 0)
            {
                Interlocked.Exchange(ref _blockDepth, 0);
                BlockInput(false);
                log.LogInformation("Remote: local input unblocked");
            }
            return (true, "block_input off");
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }
    }

    /// <summary>Apply BlockInput for the lifetime of a remote_desktop session when payload.block_input is set.</summary>
    public static IDisposable? BeginSessionBlock(bool block, ILogger log)
    {
        if (!block) return null;
        var (ok, msg) = SetBlockInput(true, log);
        if (!ok)
        {
            log.LogWarning("Remote session BlockInput failed: {Msg}", msg);
            return null;
        }
        return new SessionBlockScope(log);
    }

    private sealed class SessionBlockScope(ILogger log) : IDisposable
    {
        public void Dispose() => SetBlockInput(false, log);
    }

    private static async Task<(bool ok, string log)> FetchFileAsync(AgentApiClient client, JsonElement payload, ILogger log, CancellationToken ct)
    {
        var transferId = payload.TryGetProperty("transfer_id", out var t) ? t.GetString() ?? "" : "";
        var filename = payload.TryGetProperty("filename", out var f) ? f.GetString() ?? "file.bin" : "file.bin";
        var downloadPath = payload.TryGetProperty("download_path", out var dp) ? dp.GetString() ?? "" : "";
        if (string.IsNullOrWhiteSpace(transferId) || string.IsNullOrWhiteSpace(downloadPath))
            return (false, "transfer_id/download_path required");

        var destDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "ArNet", "RemoteFiles");
        Directory.CreateDirectory(destDir);
        var dest = Path.Combine(destDir, SanitizeFileName(filename));
        try
        {
            await client.DownloadToFileAsync(downloadPath.TrimStart('/'), dest, ct).ConfigureAwait(false);
            log.LogInformation("Remote file fetched to {Path}", dest);
            return (true, "fetched → " + dest);
        }
        catch (Exception ex)
        {
            return (false, "fetch_file: " + ex.Message);
        }
    }

    private static async Task<(bool ok, string log)> PushFileAsync(AgentApiClient client, JsonElement payload, ILogger log, CancellationToken ct)
    {
        var transferId = payload.TryGetProperty("transfer_id", out var t) ? t.GetString() ?? "" : "";
        var hostPath = payload.TryGetProperty("host_path", out var hp) ? hp.GetString() ?? "" : "";
        var uploadPath = payload.TryGetProperty("upload_path", out var up) ? up.GetString() ?? "" : "";
        if (string.IsNullOrWhiteSpace(transferId) || string.IsNullOrWhiteSpace(hostPath) || string.IsNullOrWhiteSpace(uploadPath))
            return (false, "transfer_id/host_path/upload_path required");
        if (hostPath.Contains("..", StringComparison.Ordinal) || !File.Exists(hostPath))
            return (false, "host file missing or invalid path");
        try
        {
            await using var fs = File.OpenRead(hostPath);
            await client.UploadFileAsync(uploadPath.TrimStart('/'), fs, "application/octet-stream", ct).ConfigureAwait(false);
            log.LogInformation("Remote file pushed from {Path}", hostPath);
            return (true, "pushed " + Path.GetFileName(hostPath));
        }
        catch (Exception ex)
        {
            return (false, "push_file: " + ex.Message);
        }
    }

    private static string SanitizeFileName(string name)
    {
        foreach (var c in Path.GetInvalidFileNameChars())
            name = name.Replace(c, '_');
        return string.IsNullOrWhiteSpace(name) ? "file.bin" : name;
    }

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool BlockInput([MarshalAs(UnmanagedType.Bool)] bool fBlockIt);
}
