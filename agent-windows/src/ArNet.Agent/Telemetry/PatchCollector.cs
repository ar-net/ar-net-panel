using System.Runtime.Versioning;
using System.Text.RegularExpressions;

namespace ArNet.Agent.Telemetry;

/// <summary>Windows Update Agent (COM) scan — pending software updates only (snapshot for panel missing_kb).</summary>
public static class PatchCollector
{
    private static readonly Regex KbRe = new(@"KB\d{5,9}", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

    public static List<PatchDto> Collect(ILogger? log = null)
    {
        if (!OperatingSystem.IsWindows()) return new();
        try { return CollectWindows(log); }
        catch (Exception ex)
        {
            log?.LogWarning(ex, "Skan Windows Update (WUA) nieudany.");
            return new();
        }
    }

    [SupportedOSPlatform("windows")]
    private static List<PatchDto> CollectWindows(ILogger? log)
    {
        var sessionType = Type.GetTypeFromProgID("Microsoft.Update.Session");
        if (sessionType == null)
        {
            log?.LogWarning("Brak Microsoft.Update.Session (WUA) — pomijam skan aktualizacji.");
            return new();
        }
        dynamic session = Activator.CreateInstance(sessionType)!;
        dynamic searcher = session.CreateUpdateSearcher();
        searcher.Online = false;
        dynamic result;
        try { result = searcher.Search("IsInstalled=0 and Type='Software' and IsHidden=0"); }
        catch (Exception)
        {
            searcher.Online = true;
            result = searcher.Search("IsInstalled=0 and Type='Software' and IsHidden=0");
        }
        var list = new List<PatchDto>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        int count = (int)result.Updates.Count;
        for (int i = 0; i < count; i++)
        {
            dynamic u = result.Updates.Item(i);
            string title = (string)(u.Title ?? "");
            bool reboot = false;
            try { reboot = (bool)u.RebootRequired; } catch (Exception) { }
            string classification = "";
            try
            {
                if (u.Categories != null && u.Categories.Count > 0)
                    classification = (string)(u.Categories.Item(0).Name ?? "");
            }
            catch (Exception) { }
            string severity = "";
            try { severity = (string)(u.MsrcSeverity ?? ""); } catch (Exception) { }

            var kbs = new List<string>();
            try
            {
                int kbCount = (int)u.KBArticleIDs.Count;
                for (int k = 0; k < kbCount; k++)
                {
                    string id = Convert.ToString(u.KBArticleIDs.Item(k)) ?? "";
                    if (id.Length > 0) kbs.Add(id.StartsWith("KB", StringComparison.OrdinalIgnoreCase) ? id.ToUpperInvariant() : "KB" + id);
                }
            }
            catch (Exception) { }
            if (kbs.Count == 0)
            {
                foreach (Match m in KbRe.Matches(title))
                    kbs.Add(m.Value.ToUpperInvariant());
            }
            foreach (var kb in kbs.Distinct(StringComparer.OrdinalIgnoreCase))
            {
                if (!KbRe.IsMatch(kb) || !seen.Add(kb)) continue;
                list.Add(new PatchDto
                {
                    Kb = kb.ToUpperInvariant(),
                    Title = title.Length > 300 ? title[..300] : title,
                    Classification = classification,
                    Severity = severity,
                    Installed = false,
                    RebootRequired = reboot,
                });
            }
        }
        return list;
    }

    internal static string? ExtractKb(string title)
    {
        var m = KbRe.Match(title);
        return m.Success ? m.Value.ToUpperInvariant() : null;
    }
}
