using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace ArNet.Agent.Commands;

/// <summary>
/// file_scan command: scans user profile directories (and optionally Program Files)
/// for files matching the given extensions. Wave 4 adds mtime/sha256/mime,
/// ZIP entry listing, and a short text preview for small files.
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
            ".mp3", ".mp4", ".avi", ".mkv", ".zip", ".rar", ".7z", ".tar", ".gz",
            ".jpg", ".jpeg", ".png", ".gif", ".webp", ".pdf", ".docx", ".xlsx"
        };
        int maxResults = 2000;
        long maxSizeBytes = 100L * 1024 * 1024; // 100 MB
        int maxZipEntries = 40;
        int previewBytes = 2048;

        if (payload.TryGetProperty("scan_user_profiles", out var sp)) scanProfiles = sp.GetBoolean();
        if (payload.TryGetProperty("scan_program_files", out var spf)) scanProgramFiles = spf.GetBoolean();
        if (payload.TryGetProperty("max_results", out var mr) && mr.TryGetInt32(out var mrv)) maxResults = Math.Clamp(mrv, 1, 10000);
        if (payload.TryGetProperty("max_file_size_mb", out var ms) && ms.TryGetInt32(out var msv)) maxSizeBytes = msv * 1024L * 1024;
        if (payload.TryGetProperty("max_zip_entries", out var mze) && mze.TryGetInt32(out var mzev)) maxZipEntries = Math.Clamp(mzev, 0, 200);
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
            ScanDirectory(scanPath, extensions, maxSizeBytes, maxResults, maxZipEntries, previewBytes, results);
            if (results.Count >= maxResults) break;
        }

        return (true, $"scanned {results.Count} files", results);
    }

    private static void ScanDirectory(string path, HashSet<string> extensions,
        long maxSizeBytes, int maxResults, int maxZipEntries, int previewBytes,
        List<Dictionary<string, object?>> results)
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
                    var row = new Dictionary<string, object?>
                    {
                        ["path"] = file,
                        ["kind"] = GuessKind(ext),
                        ["size_bytes"] = fi.Length,
                        ["mtime"] = fi.LastWriteTimeUtc.ToString("o"),
                        ["mime"] = GuessMime(ext),
                        ["sha256"] = HashPrefix(file, 256 * 1024),
                    };
                    if (string.Equals(ext, ".zip", StringComparison.OrdinalIgnoreCase) && maxZipEntries > 0)
                        row["zip_entries"] = ListZipEntries(file, maxZipEntries);
                    else
                        row["zip_entries"] = Array.Empty<object>();
                    if (IsTextish(ext) && fi.Length > 0 && fi.Length <= 64 * 1024)
                        row["preview_text"] = ReadPreview(file, previewBytes);
                    else
                        row["preview_text"] = "";
                    results.Add(row);
                }
                catch (Exception) { }
            }
        }
        catch (UnauthorizedAccessException) { }
        catch (Exception) { }
    }

    private static string GuessKind(string ext) => ext.ToLowerInvariant() switch
    {
        ".zip" or ".rar" or ".7z" or ".tar" or ".gz" => "archive",
        ".mp3" or ".mp4" or ".avi" or ".mkv" or ".wav" => "media",
        ".jpg" or ".jpeg" or ".png" or ".gif" or ".webp" => "image",
        ".pdf" or ".docx" or ".xlsx" or ".txt" or ".csv" or ".log" => "document",
        _ => "file",
    };

    private static string GuessMime(string ext) => ext.ToLowerInvariant() switch
    {
        ".zip" => "application/zip",
        ".pdf" => "application/pdf",
        ".mp3" => "audio/mpeg",
        ".mp4" => "video/mp4",
        ".jpg" or ".jpeg" => "image/jpeg",
        ".png" => "image/png",
        ".gif" => "image/gif",
        ".txt" or ".log" or ".csv" => "text/plain",
        _ => "application/octet-stream",
    };

    private static bool IsTextish(string ext) =>
        ext.Equals(".txt", StringComparison.OrdinalIgnoreCase)
        || ext.Equals(".log", StringComparison.OrdinalIgnoreCase)
        || ext.Equals(".csv", StringComparison.OrdinalIgnoreCase)
        || ext.Equals(".json", StringComparison.OrdinalIgnoreCase)
        || ext.Equals(".xml", StringComparison.OrdinalIgnoreCase);

    private static string HashPrefix(string path, int maxBytes)
    {
        try
        {
            using var fs = File.OpenRead(path);
            var buf = new byte[Math.Min(maxBytes, (int)Math.Min(fs.Length, maxBytes))];
            var n = fs.Read(buf, 0, buf.Length);
            if (n <= 0) return "";
            var hash = SHA256.HashData(buf.AsSpan(0, n));
            return Convert.ToHexString(hash).ToLowerInvariant();
        }
        catch { return ""; }
    }

    private static List<Dictionary<string, object?>> ListZipEntries(string path, int maxEntries)
    {
        var list = new List<Dictionary<string, object?>>();
        try
        {
            using var zip = ZipFile.OpenRead(path);
            foreach (var e in zip.Entries)
            {
                if (list.Count >= maxEntries) break;
                if (string.IsNullOrEmpty(e.FullName) || e.FullName.EndsWith('/')) continue;
                list.Add(new Dictionary<string, object?>
                {
                    ["name"] = e.FullName,
                    ["size_bytes"] = e.Length,
                    ["compressed_bytes"] = e.CompressedLength,
                });
            }
        }
        catch { /* corrupt / password zip */ }
        return list;
    }

    private static string ReadPreview(string path, int maxBytes)
    {
        try
        {
            using var fs = File.OpenRead(path);
            var buf = new byte[Math.Min(maxBytes, (int)Math.Min(fs.Length, maxBytes))];
            var n = fs.Read(buf, 0, buf.Length);
            if (n <= 0) return "";
            var text = Encoding.UTF8.GetString(buf, 0, n);
            // Drop binary noise.
            if (text.Any(ch => char.IsControl(ch) && ch is not '\r' and not '\n' and not '\t'))
                return "";
            return text.Length > maxBytes ? text[..maxBytes] : text;
        }
        catch { return ""; }
    }
}
