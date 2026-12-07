using System.Text.Json;

namespace ArNet.Agent.Commands;

/// <summary>
/// file_scan command: scans user profile directories (and optionally Program Files)
/// for files matching the given extensions. Respects max_results and max_size_mb caps.
/// Results are returned as a list and also reported via the result API.
/// </summary>
internal static class FileScan
{
    public static (bool ok, string msg, List<Dictionary<string, object?>> results) Run(JsonElement payload)
    {
        if (!OperatingSystem.IsWindows())
            return (false, "file_scan is Windows-only", new List<Dictionary<string, object?>>());

        bool scanProfiles = true;
        bool scanProgramFiles = false;
        var extraPaths = new List<string>();
        var extensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            ".mp3", ".mp4", ".avi", ".mkv", ".zip", ".rar", ".7z", ".tar", ".gz"
        };
        int maxResults = 2000;
        long maxSizeBytes = 100L * 1024 * 1024; // 100 MB

        if (payload.TryGetProperty("scan_user_profiles", out var sp)) scanProfiles = sp.GetBoolean();
        if (payload.TryGetProperty("scan_program_files", out var spf)) scanProgramFiles = spf.GetBoolean();
        if (payload.TryGetProperty("max_results", out var mr) && mr.TryGetInt32(out var mrv)) maxResults = Math.Clamp(mrv, 1, 10000);
        if (payload.TryGetProperty("max_file_size_mb", out var ms) && ms.TryGetInt32(out var msv)) maxSizeBytes = msv * 1024L * 1024;
        if (payload.TryGetProperty("include_extensions", out var exts) && exts.ValueKind == JsonValueKind.Array)
        {
            extensions.Clear();
            foreach (var e in exts.EnumerateArray())
            {
                var ext = e.GetString()?.Trim();
                if (ext != null)
                {
                    if (!ext.StartsWith('.')) ext = "." + ext;
                    extensions.Add(ext);
                }
            }
        }
        if (payload.TryGetProperty("extra_paths", out var ep) && ep.ValueKind == JsonValueKind.Array)
        {
            foreach (var p in ep.EnumerateArray())
            {
                var path = p.GetString()?.Trim();
                if (!string.IsNullOrEmpty(path)) extraPaths.Add(path);
            }
        }

        var scanPaths = new List<string>();
        if (scanProfiles)
        {
            var usersDir = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            var parentDir = Path.GetDirectoryName(usersDir) ?? "C:\\Users";
            if (Directory.Exists(parentDir))
                scanPaths.Add(parentDir);
        }
        if (scanProgramFiles)
        {
            scanPaths.Add(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));
            var pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
            if (!string.IsNullOrEmpty(pf86)) scanPaths.Add(pf86);
        }
        scanPaths.AddRange(extraPaths);

        var results = new List<Dictionary<string, object?>>();
        foreach (var scanPath in scanPaths.Distinct())
        {
            if (!Directory.Exists(scanPath)) continue;
            ScanDirectory(scanPath, extensions, maxSizeBytes, maxResults, results);
            if (results.Count >= maxResults) break;
        }

        return (true, $"scanned {results.Count} files", results);
    }

    private static void ScanDirectory(string path, HashSet<string> extensions,
        long maxSizeBytes, int maxResults, List<Dictionary<string, object?>> results)
    {
        if (results.Count >= maxResults) return;
        try
        {
            foreach (var file in Directory.EnumerateFiles(path, "*", SearchOption.AllDirectories))
            {
                if (results.Count >= maxResults) return;
                var ext = Path.GetExtension(file);
                if (!extensions.Contains(ext)) continue;
                try
                {
                    var fi = new FileInfo(file);
                    if (fi.Length > maxSizeBytes) continue;
                    results.Add(new Dictionary<string, object?>
                    {
                        ["path"] = file,
                        ["kind"] = "file",
                        ["size_bytes"] = fi.Length,
                    });
                }
                catch (Exception) { }
            }
        }
        catch (UnauthorizedAccessException) { }
        catch (Exception) { }
    }
}
