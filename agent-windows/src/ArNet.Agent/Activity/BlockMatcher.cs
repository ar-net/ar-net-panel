using System.Net;
using System.Text.RegularExpressions;

namespace ArNet.Agent.Activity;

/// <summary>
/// Fast website allow/block matcher for static (heartbeat) and dynamic (CERT) pattern sets.
/// Allow always wins. Used by hosts/NRPT UX path and by TCP/IP (WFP) second line.
/// </summary>
public sealed class BlockMatcher
{
    private readonly object _gate = new();
    private PatternSet _static = new();
    private PatternSet _dynamic = new();

    private sealed class PatternSet
    {
        public HashSet<string> ExactBlock { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> ExactAllow { get; } = new(StringComparer.OrdinalIgnoreCase);
        public List<string> SuffixBlock { get; } = new();
        public List<string> SuffixAllow { get; } = new();
    }

    public void LoadStatic(IEnumerable<BlockRule> rules)
    {
        var set = Parse(rules);
        lock (_gate) _static = set;
    }

    public void LoadDynamic(IEnumerable<BlockRule> rules)
    {
        var set = Parse(rules);
        lock (_gate) _dynamic = set;
    }

    public void ClearDynamic()
    {
        lock (_gate) _dynamic = new PatternSet();
    }

    private static PatternSet Parse(IEnumerable<BlockRule> rules)
    {
        var set = new PatternSet();
        foreach (var r in rules)
        {
            if (!string.Equals(r.Kind, "website", StringComparison.OrdinalIgnoreCase)) continue;
            var p = (r.Pattern ?? "").Trim();
            if (p.Length == 0) continue;
            var allow = string.Equals(r.Action, "allow", StringComparison.OrdinalIgnoreCase);
            if (TryParseIp(p, out _))
            {
                if (allow) set.ExactAllow.Add(p);
                else set.ExactBlock.Add(p);
                continue;
            }
            if (BlockEnforcer.IsWildcardSuffix(p, out var suffix))
            {
                if (allow) set.SuffixAllow.Add(suffix);
                else set.SuffixBlock.Add(suffix);
                continue;
            }
            var h = NormalizeHost(p);
            if (h.Length == 0) continue;
            if (allow) set.ExactAllow.Add(h);
            else set.ExactBlock.Add(h);
        }
        return set;
    }

    public bool IsBlocked(string hostOrIp)
    {
        var h = NormalizeHost(hostOrIp);
        if (h.Length == 0 && !TryParseIp(hostOrIp, out _)) return false;
        var key = h.Length > 0 ? h : hostOrIp.Trim();
        lock (_gate)
        {
            if (IsAllowed(_static, key) || IsAllowed(_dynamic, key)) return false;
            if (IsBlockedSet(_static, key) || IsBlockedSet(_dynamic, key)) return true;
            return false;
        }
    }

    /// <summary>True when static/dynamic rules explicitly allow the host (allow wins).</summary>
    public bool IsAllowed(string hostOrIp)
    {
        var h = NormalizeHost(hostOrIp);
        if (h.Length == 0 && !TryParseIp(hostOrIp, out _)) return false;
        var key = h.Length > 0 ? h : hostOrIp.Trim();
        lock (_gate)
            return IsAllowed(_static, key) || IsAllowed(_dynamic, key);
    }

    private static bool IsAllowed(PatternSet set, string key)
    {
        if (set.ExactAllow.Contains(key)) return true;
        foreach (var s in set.SuffixAllow)
        {
            if (key.Equals(s, StringComparison.OrdinalIgnoreCase)
                || key.EndsWith("." + s, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    private static bool IsBlockedSet(PatternSet set, string key)
    {
        if (set.ExactBlock.Contains(key)) return true;
        foreach (var s in set.SuffixBlock)
        {
            if (key.Equals(s, StringComparison.OrdinalIgnoreCase)
                || key.EndsWith("." + s, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    /// <summary>
    /// Hosts to resolve for proactive WFP IP filters.
    /// Dynamic CERT first; static exact hosts also included (may RST before HTML page).
    /// Literal IPs from both sets always included.
    /// </summary>
    public IReadOnlyList<string> HostsForProactiveResolve(int max = 500)
    {
        lock (_gate)
        {
            var list = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            void add(string x)
            {
                if (list.Count >= max || string.IsNullOrWhiteSpace(x)) return;
                if (!seen.Add(x)) return;
                list.Add(x);
            }
            foreach (var x in _dynamic.ExactBlock) add(x);
            foreach (var s in _dynamic.SuffixBlock)
            {
                add(s);
                add("www." + s);
            }
            // Static exact + suffix apex/www (capped) — TCP/IP second line for admin lists.
            var staticBudget = Math.Min(200, Math.Max(20, max / 2));
            var staticAdded = 0;
            foreach (var x in _static.ExactBlock)
            {
                if (list.Count >= max || staticAdded >= staticBudget) break;
                if (TryParseIp(x, out _)) { add(x); continue; }
                add(x);
                staticAdded++;
            }
            foreach (var s in _static.SuffixBlock)
            {
                if (list.Count >= max || staticAdded >= staticBudget) break;
                add(s);
                add("www." + s);
                staticAdded++;
            }
            foreach (var set in new[] { _static, _dynamic })
            {
                foreach (var x in set.ExactBlock)
                {
                    if (list.Count >= max) break;
                    if (TryParseIp(x, out _)) add(x);
                }
            }
            return list;
        }
    }

    public int BlockExactCount
    {
        get
        {
            lock (_gate) return _static.ExactBlock.Count + _dynamic.ExactBlock.Count;
        }
    }

    public int BlockSuffixCount
    {
        get
        {
            lock (_gate) return _static.SuffixBlock.Count + _dynamic.SuffixBlock.Count;
        }
    }

    /// <summary>Hosts to resolve for deny-default WFP allow exceptions (suffix apex + www).</summary>
    public IReadOnlyList<string> HostsForAllowResolve(int max, IEnumerable<string> extraAllow)
    {
        lock (_gate)
        {
            var list = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            void add(string? x)
            {
                if (string.IsNullOrWhiteSpace(x) || list.Count >= max) return;
                var h = NormalizeHost(x);
                if (h.Length == 0 && !TryParseIp(x, out _)) return;
                var key = h.Length > 0 ? h : x.Trim();
                if (!seen.Add(key)) return;
                list.Add(key);
            }
            foreach (var x in extraAllow) add(x);
            foreach (var set in new[] { _static, _dynamic })
            {
                foreach (var x in set.ExactAllow) add(x);
                foreach (var s in set.SuffixAllow)
                {
                    add(s);
                    add("www." + s);
                }
            }
            return list;
        }
    }

    internal static string NormalizeHost(string pattern)
    {
        var h = (pattern ?? "").Trim().ToLowerInvariant();
        h = h.Replace("https://", "").Replace("http://", "");
        var slash = h.IndexOf('/');
        if (slash >= 0) h = h[..slash];
        var colon = h.IndexOf(':');
        if (colon > 0 && h.Count(c => c == ':') == 1 && !h.Contains(']'))
            h = h[..colon];
        h = h.Trim('.');
        if (h.StartsWith("*.")) return "";
        if (h.StartsWith('*')) return "";
        if (IPAddress.TryParse(h, out _)) return h;
        if (!Regex.IsMatch(h, @"^[a-z0-9]([a-z0-9\-\.]{0,251}[a-z0-9])?$")) return "";
        return h;
    }

    internal static bool TryParseIp(string s, out IPAddress ip) =>
        IPAddress.TryParse((s ?? "").Trim(), out ip!);
}
