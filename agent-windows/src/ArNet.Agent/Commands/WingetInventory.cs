using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace ArNet.Agent.Commands;

/// <summary>
/// collect_winget: inventory installed WinGet packages + available upgrades (Wave 15).
/// </summary>
internal static class WingetInventory
{
    public static (bool ok, string msg, Dictionary<string, object?> details) Run(JsonElement payload)
    {
        if (!OperatingSystem.IsWindows())
            return (false, "collect_winget is Windows-only", new Dictionary<string, object?>());

        var max = 2000;
        if (payload.ValueKind == JsonValueKind.Object && payload.TryGetProperty("max", out var m) && m.TryGetInt32(out var mv))
            max = Math.Clamp(mv, 50, 5000);

        var winget = WingetUpgrade.ResolveWingetPath();
        if (winget == null)
            return (false, "winget.exe not found (install App Installer)", new Dictionary<string, object?>());

        try
        {
            var packages = new List<Dictionary<string, object?>>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            // Prefer JSON when App Installer supports it; fall back to table parse.
            if (!TryParseJsonList(winget, packages, seen, max))
                ParseTextList(RunWinget(winget, "list --accept-source-agreements --disable-interactivity"), packages, seen, max);

            // Overlay available upgrades.
            var upgrades = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            CollectUpgrades(winget, upgrades);
            foreach (var pkg in packages)
            {
                var id = pkg.TryGetValue("package_id", out var pid) ? pid?.ToString() ?? "" : "";
                if (id != "" && upgrades.TryGetValue(id, out var avail) && !string.IsNullOrWhiteSpace(avail))
                {
                    pkg["available_version"] = avail;
                    pkg["upgrade_available"] = true;
                }
            }

            return (true, $"packages={packages.Count} upgrades={upgrades.Count}", new Dictionary<string, object?>
            {
                ["packages"] = packages,
                ["package_count"] = packages.Count,
                ["upgrade_count"] = upgrades.Count,
            });
        }
        catch (Exception ex)
        {
            return (false, ex.Message, new Dictionary<string, object?>());
        }
    }

    private static bool TryParseJsonList(string winget, List<Dictionary<string, object?>> packages, HashSet<string> seen, int max)
    {
        var json = RunWinget(winget, "list --accept-source-agreements --disable-interactivity --output json");
        if (string.IsNullOrWhiteSpace(json) || json.TrimStart().StartsWith("Windows Package Manager", StringComparison.OrdinalIgnoreCase))
            return false;
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (!doc.RootElement.TryGetProperty("Sources", out var sources) || sources.ValueKind != JsonValueKind.Array)
            {
                // Some builds emit a flat Packages array.
                if (doc.RootElement.TryGetProperty("Packages", out var pkgs) && pkgs.ValueKind == JsonValueKind.Array)
                {
                    foreach (var p in pkgs.EnumerateArray())
                        AddFromJsonPackage(p, packages, seen, max);
                    return packages.Count > 0;
                }
                return false;
            }
            foreach (var src in sources.EnumerateArray())
            {
                var sourceName = src.TryGetProperty("Name", out var sn) ? sn.GetString() ?? "" : "";
                if (!src.TryGetProperty("Packages", out var pkgs) || pkgs.ValueKind != JsonValueKind.Array)
                    continue;
                foreach (var p in pkgs.EnumerateArray())
                {
                    if (packages.Count >= max) return true;
                    AddFromJsonPackage(p, packages, seen, max, sourceName);
                }
            }
            return packages.Count > 0;
        }
        catch
        {
            return false;
        }
    }

    private static void AddFromJsonPackage(JsonElement p, List<Dictionary<string, object?>> packages, HashSet<string> seen, int max, string defaultSource = "")
    {
        if (packages.Count >= max) return;
        string id = "", name = "", version = "", source = defaultSource;
        if (p.TryGetProperty("PackageIdentifier", out var pi)) id = pi.GetString() ?? "";
        if (string.IsNullOrEmpty(id) && p.TryGetProperty("Id", out var id2)) id = id2.GetString() ?? "";
        if (p.TryGetProperty("PackageName", out var pn)) name = pn.GetString() ?? "";
        if (string.IsNullOrEmpty(name) && p.TryGetProperty("Name", out var n2)) name = n2.GetString() ?? "";
        if (p.TryGetProperty("PackageVersion", out var pv)) version = pv.GetString() ?? "";
        if (string.IsNullOrEmpty(version) && p.TryGetProperty("Version", out var v2)) version = v2.GetString() ?? "";
        if (p.TryGetProperty("Source", out var s)) source = s.GetString() ?? source;
        if (p.TryGetProperty("Package", out var nested) && nested.ValueKind == JsonValueKind.Object)
        {
            if (string.IsNullOrEmpty(id) && nested.TryGetProperty("Identifier", out var nid)) id = nid.GetString() ?? "";
            if (string.IsNullOrEmpty(name) && nested.TryGetProperty("Name", out var nn)) name = nn.GetString() ?? "";
            if (string.IsNullOrEmpty(version) && nested.TryGetProperty("Version", out var nv)) version = nv.GetString() ?? "";
        }
        if (string.IsNullOrWhiteSpace(id)) id = name;
        if (string.IsNullOrWhiteSpace(id) || !seen.Add(id)) return;
        packages.Add(new Dictionary<string, object?>
        {
            ["package_id"] = id,
            ["name"] = string.IsNullOrWhiteSpace(name) ? id : name,
            ["version"] = version,
            ["available_version"] = "",
            ["source"] = source,
            ["upgrade_available"] = false,
        });
    }

    private static void ParseTextList(string text, List<Dictionary<string, object?>> packages, HashSet<string> seen, int max)
    {
        // Typical columns: Name  Id  Version  Available  Source
        var lines = text.Replace("\r\n", "\n").Split('\n');
        var headerSeen = false;
        foreach (var raw in lines)
        {
            if (packages.Count >= max) break;
            var line = raw.TrimEnd();
            if (string.IsNullOrWhiteSpace(line)) continue;
            if (line.StartsWith('-') || line.StartsWith('─')) { headerSeen = true; continue; }
            if (!headerSeen)
            {
                if (line.Contains("Name", StringComparison.OrdinalIgnoreCase) && line.Contains("Id", StringComparison.OrdinalIgnoreCase))
                    continue;
                continue;
            }
            var parts = Regex.Split(line.Trim(), @"\s{2,}");
            if (parts.Length < 3) continue;
            string name, id, version, available = "", source = "";
            if (parts.Length >= 5)
            {
                name = parts[0]; id = parts[1]; version = parts[2]; available = parts[3]; source = parts[4];
            }
            else if (parts.Length == 4)
            {
                name = parts[0]; id = parts[1]; version = parts[2]; source = parts[3];
            }
            else
            {
                name = parts[0]; id = parts[1]; version = parts[2];
            }
            if (string.IsNullOrWhiteSpace(id) || !seen.Add(id)) continue;
            var up = !string.IsNullOrWhiteSpace(available) &&
                      !available.Equals(version, StringComparison.OrdinalIgnoreCase) &&
                      !available.Equals("-", StringComparison.Ordinal);
            packages.Add(new Dictionary<string, object?>
            {
                ["package_id"] = id,
                ["name"] = name,
                ["version"] = version,
                ["available_version"] = up ? available : "",
                ["source"] = source,
                ["upgrade_available"] = up,
            });
        }
    }

    private static void CollectUpgrades(string winget, Dictionary<string, string> upgrades)
    {
        var text = RunWinget(winget, "upgrade --include-unknown --accept-source-agreements --disable-interactivity");
        var lines = text.Replace("\r\n", "\n").Split('\n');
        var headerSeen = false;
        foreach (var raw in lines)
        {
            var line = raw.TrimEnd();
            if (string.IsNullOrWhiteSpace(line)) continue;
            if (line.StartsWith('-') || line.StartsWith('─')) { headerSeen = true; continue; }
            if (!headerSeen)
            {
                if (line.Contains("Name", StringComparison.OrdinalIgnoreCase) && line.Contains("Id", StringComparison.OrdinalIgnoreCase))
                    continue;
                continue;
            }
            var parts = Regex.Split(line.Trim(), @"\s{2,}");
            if (parts.Length < 4) continue;
            var id = parts[1];
            var available = parts.Length >= 4 ? parts[3] : parts[^1];
            if (!string.IsNullOrWhiteSpace(id) && !string.IsNullOrWhiteSpace(available))
                upgrades[id] = available;
        }
    }

    private static string RunWinget(string winget, string args)
    {
        using var proc = Process.Start(new ProcessStartInfo
        {
            FileName = winget,
            Arguments = args,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
        });
        if (proc == null) return "";
        var stdout = proc.StandardOutput.ReadToEnd();
        var stderr = proc.StandardError.ReadToEnd();
        if (!proc.WaitForExit(3 * 60 * 1000))
        {
            try { proc.Kill(entireProcessTree: true); } catch { /* ignore */ }
            return stdout;
        }
        // winget often writes progress to stderr; keep stdout for parsing.
        _ = stderr;
        return stdout;
    }
}
