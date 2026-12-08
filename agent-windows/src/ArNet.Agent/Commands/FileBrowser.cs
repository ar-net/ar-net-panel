using System.Runtime.Versioning;
using System.Text.Json;
using ArNet.Agent.Api;
using Microsoft.Extensions.Logging;

namespace ArNet.Agent.Commands;

/// <summary>
/// Host file explorer: list drives/directories and push a file to the panel (file_get).
/// Paths with ".." are rejected. Max file size 256 MiB.
/// </summary>
[SupportedOSPlatform("windows")]
internal static class FileBrowser
{
    private const long MaxBytes = 256L << 20;

    public static (bool ok, string msg, Dictionary<string, object?> details) List(JsonElement payload)
    {
        if (!OperatingSystem.IsWindows())
            return (false, "file_list is Windows-only", new());

        var path = payload.TryGetProperty("path", out var p) ? (p.GetString() ?? "").Trim() : "";
        if (path.Contains("..", StringComparison.Ordinal))
            return (false, "path must not contain '..'", new());

        try
        {
            if (string.IsNullOrWhiteSpace(path) || path == "/" || path == "\\")
            {
                var drives = DriveInfo.GetDrives()
                    .Where(d => d.IsReady && (d.DriveType == DriveType.Fixed || d.DriveType == DriveType.Removable || d.DriveType == DriveType.Network))
                    .Select(d => new Dictionary<string, object?>
                    {
                        ["name"] = d.Name.TrimEnd('\\'),
                        ["path"] = d.RootDirectory.FullName,
                        ["is_dir"] = true,
                        ["size"] = d.TotalSize,
                        ["free"] = d.TotalFreeSpace,
                        ["kind"] = d.DriveType.ToString(),
                    })
                    .Cast<object>()
                    .ToList();
                return (true, "drives=" + drives.Count, new Dictionary<string, object?>
                {
                    ["path"] = "",
                    ["parent"] = "",
                    ["entries"] = drives,
                });
            }

            var full = Path.GetFullPath(path);
            if (!Directory.Exists(full))
                return (false, "directory not found: " + full, new());

            var parent = Directory.GetParent(full)?.FullName ?? "";
            var entries = new List<Dictionary<string, object?>>();
            foreach (var dir in Directory.EnumerateDirectories(full).Take(500))
            {
                var di = new DirectoryInfo(dir);
                entries.Add(new()
                {
                    ["name"] = di.Name,
                    ["path"] = di.FullName,
                    ["is_dir"] = true,
                    ["size"] = 0L,
                    ["mtime"] = di.LastWriteTimeUtc.ToString("o"),
                    ["kind"] = "dir",
                });
            }
            foreach (var file in Directory.EnumerateFiles(full).Take(1000))
            {
                var fi = new FileInfo(file);
                entries.Add(new()
                {
                    ["name"] = fi.Name,
                    ["path"] = fi.FullName,
                    ["is_dir"] = false,
                    ["size"] = fi.Length,
                    ["mtime"] = fi.LastWriteTimeUtc.ToString("o"),
                    ["kind"] = "file",
                });
            }
            entries = entries
                .OrderByDescending(e => e["is_dir"] is true)
                .ThenBy(e => (e["name"] as string) ?? "", StringComparer.OrdinalIgnoreCase)
                .ToList();

            return (true, "entries=" + entries.Count, new Dictionary<string, object?>
            {
                ["path"] = full,
                ["parent"] = parent,
                ["entries"] = entries,
            });
        }
        catch (Exception ex)
        {
            return (false, "file_list: " + ex.Message, new());
        }
    }

    public static async Task<(bool ok, string msg)> GetAsync(AgentApiClient client, JsonElement payload, ILogger log, CancellationToken ct)
    {
        if (!OperatingSystem.IsWindows())
            return (false, "file_get is Windows-only");

        var hostPath = payload.TryGetProperty("host_path", out var hp) ? (hp.GetString() ?? "").Trim() : "";
        var transferId = payload.TryGetProperty("transfer_id", out var t) ? (t.GetString() ?? "").Trim() : "";
        var uploadPath = payload.TryGetProperty("upload_path", out var up) ? (up.GetString() ?? "").Trim() : "";
        if (string.IsNullOrWhiteSpace(hostPath) || string.IsNullOrWhiteSpace(transferId) || string.IsNullOrWhiteSpace(uploadPath))
            return (false, "host_path/transfer_id/upload_path required");
        if (hostPath.Contains("..", StringComparison.Ordinal))
            return (false, "invalid host_path");

        try
        {
            var full = Path.GetFullPath(hostPath);
            if (!File.Exists(full))
                return (false, "file not found");
            var len = new FileInfo(full).Length;
            if (len > MaxBytes)
                return (false, "file exceeds 256 MiB limit");

            await using var fs = File.OpenRead(full);
            await client.UploadFileAsync(uploadPath.TrimStart('/'), fs, "application/octet-stream", ct).ConfigureAwait(false);
            log.LogInformation("file_get pushed {Path} ({Bytes} B)", full, len);
            return (true, "pushed " + Path.GetFileName(full));
        }
        catch (Exception ex)
        {
            return (false, "file_get: " + ex.Message);
        }
    }

    public static async Task<(bool ok, string msg)> PutAsync(AgentApiClient client, JsonElement payload, ILogger log, CancellationToken ct)
    {
        if (!OperatingSystem.IsWindows())
            return (false, "file_put is Windows-only");

        var hostPath = payload.TryGetProperty("host_path", out var hp) ? (hp.GetString() ?? "").Trim() : "";
        var transferId = payload.TryGetProperty("transfer_id", out var t) ? (t.GetString() ?? "").Trim() : "";
        var downloadPath = payload.TryGetProperty("download_path", out var dp) ? (dp.GetString() ?? "").Trim() : "";
        if (string.IsNullOrWhiteSpace(hostPath) || string.IsNullOrWhiteSpace(transferId) || string.IsNullOrWhiteSpace(downloadPath))
            return (false, "host_path/transfer_id/download_path required");
        if (hostPath.Contains("..", StringComparison.Ordinal))
            return (false, "invalid host_path");

        try
        {
            var full = Path.GetFullPath(hostPath);
            var dir = Path.GetDirectoryName(full);
            if (!string.IsNullOrEmpty(dir))
                Directory.CreateDirectory(dir);

            var tmp = full + ".arnet-partial";
            await client.DownloadToFileAsync(downloadPath.TrimStart('/'), tmp, ct).ConfigureAwait(false);
            var len = new FileInfo(tmp).Length;
            if (len > MaxBytes)
            {
                File.Delete(tmp);
                return (false, "file exceeds 256 MiB limit");
            }
            File.Move(tmp, full, overwrite: true);
            log.LogInformation("file_put wrote {Path} ({Bytes} B)", full, len);
            return (true, "wrote " + Path.GetFileName(full));
        }
        catch (Exception ex)
        {
            return (false, "file_put: " + ex.Message);
        }
    }
}
