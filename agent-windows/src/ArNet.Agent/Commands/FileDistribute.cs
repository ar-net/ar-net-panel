using System.Runtime.Versioning;
using System.Text.Json;

namespace ArNet.Agent.Commands;

/// <summary>
/// Distribute a file to the host: download from URL (panel/catalog) or copy from UNC/local source.
/// Thin WMI-copy substitute used by Wave 7 file distribution.
/// </summary>
[SupportedOSPlatform("windows")]
public static class FileDistribute
{
    public static async Task<(bool ok, string msg)> RunAsync(JsonElement payload, CancellationToken ct)
    {
        var dest = payload.TryGetProperty("dest_path", out var d) ? (d.GetString() ?? "").Trim() : "";
        if (dest.Length == 0)
            return (false, "dest_path required");
        try
        {
            var destDir = Path.GetDirectoryName(dest);
            if (!string.IsNullOrEmpty(destDir))
                Directory.CreateDirectory(destDir);

            if (payload.TryGetProperty("url", out var u) && u.ValueKind == JsonValueKind.String)
            {
                var url = (u.GetString() ?? "").Trim();
                if (url.Length == 0) return (false, "url empty");
                using var http = new HttpClient { Timeout = TimeSpan.FromMinutes(10) };
                using var resp = await http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
                resp.EnsureSuccessStatusCode();
                await using var stream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
                await using var fs = File.Create(dest);
                await stream.CopyToAsync(fs, ct).ConfigureAwait(false);
                return (true, "downloaded to " + dest);
            }

            var src = payload.TryGetProperty("source_path", out var s) ? (s.GetString() ?? "").Trim() : "";
            if (src.Length == 0)
                return (false, "url or source_path required");
            if (!File.Exists(src))
                return (false, "source not found: " + src);
            File.Copy(src, dest, overwrite: true);
            return (true, "copied " + src + " → " + dest);
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }
    }
}
