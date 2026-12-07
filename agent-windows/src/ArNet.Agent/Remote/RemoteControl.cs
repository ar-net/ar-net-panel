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
            "fetch_file" => await FetchFileAsync(client, payload, log, ct).ConfigureAwait(false),
            "push_file" => await PushFileAsync(client, payload, log, ct).ConfigureAwait(false),
            _ => (false, "unknown remote_control action: " + action),
        };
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
