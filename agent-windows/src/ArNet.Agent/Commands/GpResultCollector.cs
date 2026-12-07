using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Xml.Linq;

namespace ArNet.Agent.Commands;

/// <summary>
/// collect_gpresult: runs gpresult (/X preferred, /R fallback) and returns a JSON-friendly RSoP summary.
/// Read-only on the host — does not modify Group Policy on the domain controller.
/// </summary>
internal static class GpResultCollector
{
    public static async Task<(bool ok, string msg, Dictionary<string, object?>? details)> CollectAsync(
        JsonElement payload, CancellationToken ct)
    {
        if (!OperatingSystem.IsWindows())
            return (false, "collect_gpresult is Windows-only", null);

        var scope = payload.TryGetProperty("scope", out var sc) ? (sc.GetString() ?? "both").ToLowerInvariant() : "both";
        var preferXml = !payload.TryGetProperty("use_xml", out var ux) || ux.ValueKind != JsonValueKind.False;

        string? xmlPath = null;
        string? textOut = null;
        var log = new StringBuilder();

        if (preferXml)
        {
            xmlPath = Path.Combine(Path.GetTempPath(), $"arnet-gpresult-{Guid.NewGuid():N}.xml");
            var (xOk, xMsg, xLog) = await RunGpResultAsync($"/X \"{xmlPath}\"", ct);
            log.AppendLine(xLog);
            if (!xOk || !File.Exists(xmlPath))
            {
                preferXml = false;
                log.AppendLine("gpresult /X failed; trying /R");
            }
        }

        if (!preferXml)
        {
            var args = scope switch
            {
                "computer" => "/R /SCOPE COMPUTER",
                "user" => "/R /SCOPE USER",
                _ => "/R"
            };
            var (tOk, tMsg, tLog) = await RunGpResultAsync(args, ct);
            log.AppendLine(tLog);
            if (!tOk)
                return (false, tMsg, new Dictionary<string, object?> { ["log_excerpt"] = Trunc(log.ToString(), 4000) });
            textOut = tMsg;
        }

        Dictionary<string, object?> summary;
        if (xmlPath != null && File.Exists(xmlPath))
        {
            try
            {
                summary = ParseGpResultXml(File.ReadAllText(xmlPath, Encoding.Unicode), scope);
            }
            catch (Exception ex)
            {
                if (textOut == null)
                {
                    var (tOk, tMsg, tLog) = await RunGpResultAsync("/R", ct);
                    log.AppendLine(tLog);
                    textOut = tOk ? tMsg : "";
                }
                summary = ParseGpResultText(textOut ?? "", scope);
                summary["parse_warning"] = ex.Message;
            }
            finally
            {
                try { File.Delete(xmlPath); } catch { /* ignore */ }
            }
        }
        else
        {
            summary = ParseGpResultText(textOut ?? "", scope);
        }

        summary["collected_at"] = DateTimeOffset.UtcNow.ToString("o");
        summary["scope"] = scope;

        var det = new Dictionary<string, object?>
        {
            ["summary"] = summary,
            ["computer_gpo_count"] = CountGpos(summary, "computer"),
            ["user_gpo_count"] = CountGpos(summary, "user"),
            ["log_excerpt"] = Trunc(log.ToString(), 4000),
        };
        return (true, "gpresult collected", det);
    }

    private static int CountGpos(Dictionary<string, object?> summary, string key)
    {
        if (!summary.TryGetValue(key, out var block) || block is not Dictionary<string, object?> dict)
            return 0;
        if (dict.TryGetValue("count", out var c) && c is int n)
            return n;
        if (dict.TryGetValue("gpos", out var g) && g is List<Dictionary<string, object?>> list)
            return list.Count;
        return 0;
    }

    private static async Task<(bool ok, string stdout, string log)> RunGpResultAsync(string arguments, CancellationToken ct)
    {
        var psi = new ProcessStartInfo
        {
            FileName = "gpresult.exe",
            Arguments = arguments,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        using var proc = new Process { StartInfo = psi };
        var sbOut = new StringBuilder();
        var sbErr = new StringBuilder();
        proc.OutputDataReceived += (_, e) => { if (e.Data != null) sbOut.AppendLine(e.Data); };
        proc.ErrorDataReceived += (_, e) => { if (e.Data != null) sbErr.AppendLine(e.Data); };
        proc.Start();
        proc.BeginOutputReadLine();
        proc.BeginErrorReadLine();
        await proc.WaitForExitAsync(ct);
        var log = $"gpresult {arguments} exit={proc.ExitCode}\n{sbErr}";
        var ok = proc.ExitCode == 0;
        return (ok, sbOut.ToString(), log);
    }

    private static Dictionary<string, object?> ParseGpResultXml(string xml, string scope)
    {
        var doc = XDocument.Parse(xml);
        var comp = ExtractGposFromXml(doc, "Computer");
        var user = ExtractGposFromXml(doc, "User");
        var summary = new Dictionary<string, object?>();
        if (scope is "both" or "computer")
            summary["computer"] = comp;
        if (scope is "both" or "user")
            summary["user"] = user;
        return summary;
    }

    private static Dictionary<string, object?> ExtractGposFromXml(XDocument doc, string sectionLocalName)
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var el in doc.Descendants())
        {
            if (!string.Equals(el.Name.LocalName, sectionLocalName, StringComparison.OrdinalIgnoreCase))
                continue;
            foreach (var gpo in el.Descendants().Where(d => d.Name.LocalName == "GPO" || d.Name.LocalName == "Name"))
            {
                if (gpo.Name.LocalName == "Name")
                {
                    var n = gpo.Value?.Trim();
                    if (!string.IsNullOrEmpty(n))
                        names.Add(n);
                }
                else
                {
                    var nameEl = gpo.Elements().FirstOrDefault(e => e.Name.LocalName == "Name");
                    var n = nameEl?.Value?.Trim();
                    if (!string.IsNullOrEmpty(n))
                        names.Add(n);
                }
            }
        }

        // RSOP schema: GPO blocks under *Results nodes
        foreach (var results in doc.Descendants().Where(d =>
                     d.Name.LocalName.Equals(sectionLocalName + "Results", StringComparison.OrdinalIgnoreCase)))
        {
            foreach (var nameEl in results.Descendants().Where(d => d.Name.LocalName == "Name" && d.Parent?.Name.LocalName == "GPO"))
            {
                var n = nameEl.Value?.Trim();
                if (!string.IsNullOrEmpty(n))
                    names.Add(n);
            }
        }

        var gpos = names.OrderBy(x => x, StringComparer.OrdinalIgnoreCase)
            .Select(n => new Dictionary<string, object?> { ["name"] = n })
            .ToList();
        return new Dictionary<string, object?>
        {
            ["gpos"] = gpos,
            ["count"] = gpos.Count,
        };
    }

    private static Dictionary<string, object?> ParseGpResultText(string text, string scope)
    {
        var computer = ParseGpoSection(text, "Computer Configuration");
        var user = ParseGpoSection(text, "User Configuration");
        var summary = new Dictionary<string, object?>();
        if (scope is "both" or "computer")
            summary["computer"] = computer;
        if (scope is "both" or "user")
            summary["user"] = user;
        return summary;
    }

    private static Dictionary<string, object?> ParseGpoSection(string text, string sectionMarker)
    {
        var lines = text.Replace("\r\n", "\n").Split('\n');
        var gpos = new List<Dictionary<string, object?>>();
        var inSection = false;
        var inApplied = false;
        foreach (var raw in lines)
        {
            var line = raw.TrimEnd();
            if (line.Contains(sectionMarker, StringComparison.OrdinalIgnoreCase))
            {
                inSection = true;
                inApplied = false;
                continue;
            }
            if (!inSection) continue;
            if (line.StartsWith("-----", StringComparison.Ordinal))
                break;
            if (line.Contains("Applied Group Policy Objects", StringComparison.OrdinalIgnoreCase))
            {
                inApplied = true;
                continue;
            }
            if (inApplied)
            {
                if (string.IsNullOrWhiteSpace(line))
                {
                    if (gpos.Count > 0) break;
                    continue;
                }
                if (line.StartsWith("The following", StringComparison.OrdinalIgnoreCase)
                    || line.StartsWith("Następujące", StringComparison.OrdinalIgnoreCase))
                    continue;
                if (line.StartsWith("    ") || line.StartsWith("\t"))
                {
                    var name = line.Trim();
                    if (!string.IsNullOrEmpty(name) && !name.StartsWith('{'))
                        gpos.Add(new Dictionary<string, object?> { ["name"] = name });
                }
                else if (gpos.Count > 0)
                    break;
            }
        }
        return new Dictionary<string, object?>
        {
            ["gpos"] = gpos,
            ["count"] = gpos.Count,
        };
    }

    private static string Trunc(string s, int max) =>
        s.Length <= max ? s : s[^max..];
}