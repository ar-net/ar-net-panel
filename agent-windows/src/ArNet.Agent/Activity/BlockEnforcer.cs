using System.Diagnostics;
using System.Runtime.Versioning;
using System.Text;
using System.Text.RegularExpressions;

namespace ArNet.Agent.Activity;

/// <summary>
/// Enforces Activity block rules: kill matching apps; sinkhole websites via hosts file
/// and substitute Axence-style block HTML on the host LAN IP :80/:443 (local CA for HTTPS).
/// </summary>
[SupportedOSPlatform("windows")]
public static class BlockEnforcer
{
    private const string MarkerBegin = "# BEGIN ArNet-Block";
    private const string MarkerEnd = "# END ArNet-Block";
    private static readonly string HostsPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.System), "drivers", "etc", "hosts");
    private static readonly object PageGate = new();
    private static BlockPageServer? PageServer;

    public static void Enforce(ActivityPolicy policy, ILogger log)
    {
        try
        {
            if (policy.BlockApps)
                KillBlockedApps(policy.BlockRules, log);
            // Enforce when the flag is on OR website rules/lists were delivered (server may auto-enable).
            var hasWebsiteRules = policy.BlockRules.Any(r =>
                string.Equals(r.Kind, "website", StringComparison.OrdinalIgnoreCase)
                && !string.IsNullOrWhiteSpace(r.Pattern));
            if (policy.BlockWebsites || hasWebsiteRules)
            {
                var sink = BlockSinkhole.ResolveIpv4();
                ApplyHostsBlocks(policy.BlockRules, sink, log);
                EnsureBlockPage(true, policy.BlockPageHtml, sink, log);
            }
            else
            {
                ClearHostsBlocks(log);
                EnsureBlockPage(false, "", "", log);
            }
        }
        catch (Exception ex)
        {
            log.LogWarning(ex, "BlockEnforcer failed");
        }
    }

    private static void EnsureBlockPage(bool enabled, string html, string bindIpv4, ILogger log)
    {
        lock (PageGate)
        {
            PageServer ??= new BlockPageServer(log);
            PageServer.Apply(enabled, html, bindIpv4);
        }
    }

    private static void KillBlockedApps(List<BlockRule> rules, ILogger log)
    {
        var blocks = rules.Where(r =>
            string.Equals(r.Kind, "app", StringComparison.OrdinalIgnoreCase)
            && string.Equals(r.Action, "block", StringComparison.OrdinalIgnoreCase)
            && !string.IsNullOrWhiteSpace(r.Pattern)).ToList();
        var allows = rules.Where(r =>
            string.Equals(r.Kind, "app", StringComparison.OrdinalIgnoreCase)
            && string.Equals(r.Action, "allow", StringComparison.OrdinalIgnoreCase)
            && !string.IsNullOrWhiteSpace(r.Pattern)).ToList();
        if (blocks.Count == 0) return;

        foreach (var p in Process.GetProcesses())
        {
            try
            {
                var name = SafeExe(p);
                if (string.IsNullOrEmpty(name)) { p.Dispose(); continue; }
                if (allows.Any(a => Match(name, a.Pattern))) { p.Dispose(); continue; }
                if (!blocks.Any(b => Match(name, b.Pattern))) { p.Dispose(); continue; }
                if (IsProtected(name)) { p.Dispose(); continue; }
                log.LogInformation("BlockEnforcer: killing blocked app {Exe} (pid {Pid})", name, p.Id);
                try { p.Kill(entireProcessTree: true); } catch { try { p.Kill(); } catch { /* ignore */ } }
                p.Dispose();
            }
            catch { try { p.Dispose(); } catch { /* ignore */ } }
        }
    }

    private static bool IsProtected(string name) =>
        name.Equals("ArNetAgent.exe", StringComparison.OrdinalIgnoreCase)
        || name.Equals("ArNetRemoteHelper.exe", StringComparison.OrdinalIgnoreCase)
        || name.Equals("csrss.exe", StringComparison.OrdinalIgnoreCase)
        || name.Equals("winlogon.exe", StringComparison.OrdinalIgnoreCase)
        || name.Equals("lsass.exe", StringComparison.OrdinalIgnoreCase)
        || name.Equals("services.exe", StringComparison.OrdinalIgnoreCase)
        || name.Equals("explorer.exe", StringComparison.OrdinalIgnoreCase);

    private static void ApplyHostsBlocks(List<BlockRule> rules, string sinkIpv4, ILogger log)
    {
        if (string.IsNullOrWhiteSpace(sinkIpv4))
            sinkIpv4 = BlockSinkhole.ResolveIpv4();

        var blocks = rules.Where(r =>
            string.Equals(r.Kind, "website", StringComparison.OrdinalIgnoreCase)
            && string.Equals(r.Action, "block", StringComparison.OrdinalIgnoreCase)
            && !string.IsNullOrWhiteSpace(r.Pattern)).Select(r => NormalizeHost(r.Pattern)).Where(h => h.Length > 0).Distinct().ToList();
        var allows = new HashSet<string>(rules.Where(r =>
            string.Equals(r.Kind, "website", StringComparison.OrdinalIgnoreCase)
            && string.Equals(r.Action, "allow", StringComparison.OrdinalIgnoreCase)
            && !string.IsNullOrWhiteSpace(r.Pattern)).Select(r => NormalizeHost(r.Pattern)), StringComparer.OrdinalIgnoreCase);
        blocks = blocks.Where(h => !allows.Contains(h)).ToList();

        var sb = new StringBuilder();
        sb.AppendLine(MarkerBegin);
        sb.AppendLine("# Managed by Ar-Net Agent — do not edit");
        sb.AppendLine("# Sinkhole IP: " + sinkIpv4);
        // Dynamic lists (e.g. CERT.pl) can be large; hosts still caps for file size.
        foreach (var h in blocks.Take(20_000))
        {
            sb.AppendLine(sinkIpv4 + " " + h);
            if (!h.StartsWith("www.", StringComparison.OrdinalIgnoreCase))
                sb.AppendLine(sinkIpv4 + " www." + h);
        }
        sb.AppendLine(MarkerEnd);

        var existing = File.Exists(HostsPath) ? File.ReadAllText(HostsPath, Encoding.ASCII) : "";
        var without = StripMarked(existing);
        var next = without.TrimEnd() + Environment.NewLine + sb;
        if (string.Equals(existing.Replace("\r\n", "\n"), next.Replace("\r\n", "\n"), StringComparison.Ordinal))
            return;
        File.WriteAllText(HostsPath, next, Encoding.ASCII);
        log.LogInformation("BlockEnforcer: hosts updated ({Count} domains, sink {Ip})", blocks.Count, sinkIpv4);
    }

    private static void ClearHostsBlocks(ILogger log)
    {
        if (!File.Exists(HostsPath)) return;
        var existing = File.ReadAllText(HostsPath, Encoding.ASCII);
        if (!existing.Contains(MarkerBegin, StringComparison.Ordinal)) return;
        var next = StripMarked(existing);
        File.WriteAllText(HostsPath, next, Encoding.ASCII);
        log.LogInformation("BlockEnforcer: hosts ArNet block section cleared");
    }

    private static string StripMarked(string text)
    {
        var start = text.IndexOf(MarkerBegin, StringComparison.Ordinal);
        if (start < 0) return text;
        var end = text.IndexOf(MarkerEnd, start, StringComparison.Ordinal);
        if (end < 0) return text[..start].TrimEnd() + Environment.NewLine;
        end += MarkerEnd.Length;
        while (end < text.Length && (text[end] == '\r' || text[end] == '\n')) end++;
        return (text[..start] + text[end..]).TrimEnd() + Environment.NewLine;
    }

    private static string NormalizeHost(string pattern)
    {
        var h = pattern.Trim().ToLowerInvariant();
        h = h.Replace("https://", "").Replace("http://", "");
        var slash = h.IndexOf('/');
        if (slash >= 0) h = h[..slash];
        h = h.Trim('.');
        if (h.StartsWith("*.")) h = h[2..];
        if (!Regex.IsMatch(h, @"^[a-z0-9]([a-z0-9\-\.]{0,251}[a-z0-9])?$")) return "";
        return h;
    }

    private static bool Match(string value, string pattern)
    {
        pattern = (pattern ?? "").Trim();
        if (pattern.Length == 0) return false;
        if (pattern.Contains('*') || pattern.Contains('?'))
        {
            var rx = "^" + Regex.Escape(pattern).Replace("\\*", ".*").Replace("\\?", ".") + "$";
            return Regex.IsMatch(value, rx, RegexOptions.IgnoreCase);
        }
        return value.Contains(pattern, StringComparison.OrdinalIgnoreCase)
               || Path.GetFileNameWithoutExtension(value).Equals(Path.GetFileNameWithoutExtension(pattern), StringComparison.OrdinalIgnoreCase);
    }

    private static string SafeExe(Process p)
    {
        try { return Path.GetFileName(p.MainModule?.FileName ?? p.ProcessName + ".exe"); }
        catch { return p.ProcessName + ".exe"; }
    }
}
