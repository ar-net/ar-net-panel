using System.Diagnostics;
using System.Runtime.Versioning;
using System.Text;
using System.Text.RegularExpressions;

namespace ArNet.Agent.Activity;

/// <summary>
/// Enforces Activity block rules: kill matching apps; sinkhole websites via hosts file
/// (exact names) plus DNS/NRPT for <c>*.domain</c> wildcards; serve block HTML on :80/:443;
/// optional TCP/IP (WFP ALE) second line via <see cref="BlockTcpFilter"/>.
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

    public static void Enforce(ActivityPolicy policy, BlockMatcher matcher, ILogger log)
    {
        try
        {
            if (policy.BlockApps)
                KillBlockedApps(policy.BlockRules, policy.BlockAppMessage, log);
            // Hosts/NRPT UX uses static heartbeat rules (admin wildcards). Dynamic CERT stays in matcher + WFP.
            var hasWebsiteRules = policy.BlockRules.Any(r =>
                string.Equals(r.Kind, "website", StringComparison.OrdinalIgnoreCase)
                && !string.IsNullOrWhiteSpace(r.Pattern));
            var hasMatcher = matcher.BlockExactCount > 0 || matcher.BlockSuffixCount > 0;
            if (policy.BlockWebsites || hasWebsiteRules || hasMatcher)
            {
                var sink = BlockSinkhole.ResolveIpv4();
                ApplyWebsiteBlocks(policy.BlockRules, sink, log);
                EnsureBlockPage(true, policy.BlockPageHtml, sink, log);
            }
            else
            {
                ClearHostsBlocks(log);
                BlockDnsSinkhole.GetOrCreate(log).Clear(log);
                EnsureBlockPage(false, "", "", log);
            }

            var tcpipOn = policy.TcpipFilterEnabled && (policy.BlockWebsites || hasWebsiteRules || hasMatcher);
            if (policy.WebDenyDefault && policy.TcpipFilterEnabled)
            {
                BlockTcpFilter.Apply(false, matcher, log);
                BlockTcpFilter.ApplyDenyDefault(true, matcher, policy.WebAllowList, log);
            }
            else
            {
                BlockTcpFilter.ApplyDenyDefault(false, matcher, policy.WebAllowList, log);
                BlockTcpFilter.Apply(tcpipOn, matcher, log);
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

    private static void KillBlockedApps(List<BlockRule> rules, string message, ILogger log)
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
                BlockViolationLog.Record("app", name, "process terminated (pid " + p.Id + ")");
                try { p.Kill(entireProcessTree: true); } catch { try { p.Kill(); } catch { /* ignore */ } }
                var tip = string.IsNullOrWhiteSpace(message)
                    ? $"Zablokowano uruchomienie aplikacji: {name}"
                    : message.Replace("{app}", name, StringComparison.OrdinalIgnoreCase);
                Tray.TrayHub.Publish("block_app", tip);
                p.Dispose();
            }
            catch { try { p.Dispose(); } catch { /* ignore */ } }
        }
    }

    private static bool IsProtected(string name) =>
        name.Equals("ArNetAgent.exe", StringComparison.OrdinalIgnoreCase)
        || name.Equals("ArNetAgentTray.exe", StringComparison.OrdinalIgnoreCase)
        || name.Equals("ArNetRemoteHelper.exe", StringComparison.OrdinalIgnoreCase)
        || name.Equals("csrss.exe", StringComparison.OrdinalIgnoreCase)
        || name.Equals("winlogon.exe", StringComparison.OrdinalIgnoreCase)
        || name.Equals("lsass.exe", StringComparison.OrdinalIgnoreCase)
        || name.Equals("services.exe", StringComparison.OrdinalIgnoreCase)
        || name.Equals("explorer.exe", StringComparison.OrdinalIgnoreCase);

    private static void ApplyWebsiteBlocks(List<BlockRule> rules, string sinkIpv4, ILogger log)
    {
        if (string.IsNullOrWhiteSpace(sinkIpv4))
            sinkIpv4 = BlockSinkhole.ResolveIpv4();

        var blockRaw = rules.Where(r =>
            string.Equals(r.Kind, "website", StringComparison.OrdinalIgnoreCase)
            && string.Equals(r.Action, "block", StringComparison.OrdinalIgnoreCase)
            && !string.IsNullOrWhiteSpace(r.Pattern)).Select(r => r.Pattern.Trim()).ToList();
        var allowRaw = rules.Where(r =>
            string.Equals(r.Kind, "website", StringComparison.OrdinalIgnoreCase)
            && string.Equals(r.Action, "allow", StringComparison.OrdinalIgnoreCase)
            && !string.IsNullOrWhiteSpace(r.Pattern)).Select(r => r.Pattern.Trim()).ToList();

        var exactHosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var wildSuffixes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in blockRaw)
        {
            if (IsWildcardSuffix(p, out var suffix))
            {
                wildSuffixes.Add(suffix);
                // Also pin apex + www in hosts so the bare domain is blocked without DNS round-trip.
                exactHosts.Add(suffix);
                exactHosts.Add("www." + suffix);
            }
            else
            {
                var h = NormalizeExactHost(p);
                if (h.Length == 0) continue;
                exactHosts.Add(h);
                if (!h.StartsWith("www.", StringComparison.OrdinalIgnoreCase))
                    exactHosts.Add("www." + h);
            }
        }

        var allowExact = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var allowPatterns = new List<string>();
        foreach (var p in allowRaw)
        {
            if (IsWildcardSuffix(p, out var suffix))
            {
                allowPatterns.Add("*." + suffix);
                exactHosts.Remove(suffix);
                exactHosts.Remove("www." + suffix);
                wildSuffixes.Remove(suffix);
            }
            else
            {
                var h = NormalizeExactHost(p);
                if (h.Length == 0) continue;
                allowExact.Add(h);
                exactHosts.Remove(h);
                exactHosts.Remove("www." + h);
            }
        }

        // Exact allow also punches through wildcard suffix (e.g. allow api.ar-net.info under *.ar-net.info).
        foreach (var a in allowExact.ToList())
            allowPatterns.Add(a);

        WriteHosts(exactHosts.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).Take(20_000).ToList(), sinkIpv4, log);
        BlockDnsSinkhole.GetOrCreate(log).Apply(wildSuffixes, allowPatterns, sinkIpv4, log);
    }

    private static void WriteHosts(List<string> hosts, string sinkIpv4, ILogger log)
    {
        var sb = new StringBuilder();
        sb.AppendLine(MarkerBegin);
        sb.AppendLine("# Managed by Ar-Net Agent — do not edit");
        sb.AppendLine("# Sinkhole IP: " + sinkIpv4);
        sb.AppendLine("# Exact names in hosts; *.suffix wildcards use DNS/NRPT (BlockDnsSinkhole)");
        sb.AppendLine("# IPv6 ::1 pins stop AAAA from reaching the real site when only IPv4 is sinkholed");
        foreach (var h in hosts)
        {
            sb.AppendLine(sinkIpv4 + " " + h);
            sb.AppendLine("::1 " + h);
        }
        sb.AppendLine(MarkerEnd);

        var existing = File.Exists(HostsPath) ? File.ReadAllText(HostsPath, Encoding.ASCII) : "";
        var without = StripMarked(existing);
        var next = without.TrimEnd() + Environment.NewLine + sb;
        if (string.Equals(existing.Replace("\r\n", "\n"), next.Replace("\r\n", "\n"), StringComparison.Ordinal))
            return;
        File.WriteAllText(HostsPath, next, Encoding.ASCII);
        log.LogInformation("BlockEnforcer: hosts updated ({Count} domains, sink {Ip})", hosts.Count, sinkIpv4);
        try
        {
            using var p = Process.Start(new ProcessStartInfo
            {
                FileName = "ipconfig",
                Arguments = "/flushdns",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            });
            p?.WaitForExit(5000);
        }
        catch { /* ignore */ }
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

    /// <summary>True for <c>*.example.com</c> (and bare <c>*</c> prefix forms).</summary>
    internal static bool IsWildcardSuffix(string pattern, out string suffix)
    {
        suffix = "";
        var h = (pattern ?? "").Trim().ToLowerInvariant();
        h = h.Replace("https://", "").Replace("http://", "");
        var slash = h.IndexOf('/');
        if (slash >= 0) h = h[..slash];
        h = h.Trim('.');
        if (!h.StartsWith("*.", StringComparison.Ordinal) && !h.StartsWith('*'))
            return false;
        if (h.StartsWith("*.")) h = h[2..];
        else h = h.TrimStart('*').TrimStart('.');
        if (h.Length == 0) return false;
        if (!Regex.IsMatch(h, @"^[a-z0-9]([a-z0-9\-\.]{0,251}[a-z0-9])?$")) return false;
        suffix = h;
        return true;
    }

    private static string NormalizeExactHost(string pattern)
    {
        var h = pattern.Trim().ToLowerInvariant();
        h = h.Replace("https://", "").Replace("http://", "");
        var slash = h.IndexOf('/');
        if (slash >= 0) h = h[..slash];
        h = h.Trim('.');
        // Exact-host path must not keep a leading wildcard.
        if (h.StartsWith("*.")) return "";
        if (h.StartsWith('*')) return "";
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
