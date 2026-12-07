using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Text;

namespace ArNet.Agent.Activity;

/// <summary>
/// User-mode TCP/IP stack integration (Axence-like): outbound connect blocks via Windows
/// Filtering Platform ALE layers, expressed as Firewall rules that map to
/// ALE_AUTH_CONNECT_V4/V6. Hosts/NRPT remain for the HTML block page UX.
/// Resolves public A records via UDP DNS (bypassing local hosts sinkhole).
/// </summary>
[SupportedOSPlatform("windows")]
public static class BlockTcpFilter
{
    private const string RulePrefix = "ArNet-TCPIP-";
    private const string DenyRulePrefix = "ArNet-TCPIP-DENY-";
    private const string DenyAllowPrefix = "ArNet-TCPIP-DENY-ALLOW-";
    private const int MaxIps = 2000;
    private static readonly IPEndPoint[] Resolvers =
    {
        new(IPAddress.Parse("1.1.1.1"), 53),
        new(IPAddress.Parse("8.8.8.8"), 53),
    };
    private static readonly object Gate = new();
    private static readonly HashSet<string> ActiveIps = new(StringComparer.OrdinalIgnoreCase);
    private static readonly Dictionary<string, DateTimeOffset> HostResolvedAt = new(StringComparer.OrdinalIgnoreCase);
    private static bool Enabled;

    public static void Apply(bool enabled, BlockMatcher matcher, ILogger log)
    {
        lock (Gate)
        {
            Enabled = enabled;
            if (!enabled)
            {
                ClearRules(log);
                ClearDenyDefaultRules(log);
                ActiveIps.Clear();
                HostResolvedAt.Clear();
                return;
            }
        }
        ClearDenyDefaultRules(log);

        var hosts = matcher.HostsForProactiveResolve(400);
        var ips = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var h in hosts)
        {
            foreach (var ip in ResolvePublic(h, log))
                ips.Add(ip);
        }
        SyncFirewall(ips, log);
    }

    /// <summary>Reactive path: DNS sample saw a blocked host — resolve real IP and add filter.</summary>
    public static void ObserveBlockedHost(string host, BlockMatcher matcher, ILogger log)
    {
        bool on;
        lock (Gate) on = Enabled;
        if (!on) return;
        if (!matcher.IsBlocked(host)) return;
        var now = DateTimeOffset.UtcNow;
        lock (Gate)
        {
            if (HostResolvedAt.TryGetValue(host, out var at) && (now - at).TotalMinutes < 5)
                return;
            HostResolvedAt[host] = now;
            if (HostResolvedAt.Count > 5000)
            {
                foreach (var old in HostResolvedAt.OrderBy(kv => kv.Value).Take(1000).Select(kv => kv.Key).ToList())
                    HostResolvedAt.Remove(old);
            }
        }
        var ips = ResolvePublic(host, log);
        if (ips.Count == 0) return;
        lock (Gate)
        {
            var changed = false;
            foreach (var ip in ips)
            {
                if (ActiveIps.Count >= MaxIps) break;
                if (ActiveIps.Add(ip)) changed = true;
            }
            if (!changed) return;
            WriteFirewallSnapshot(ActiveIps, log);
        }
        BlockViolationLog.Record("website", host, "tcpip connect block (resolved IP)");
    }

    /// <summary>
    /// Deny-default: block outbound HTTP/HTTPS (ports 80/443) except resolved allowlist IPs.
    /// Best-effort — domain changes require DNS observations or policy refresh.
    /// </summary>
    public static void ApplyDenyDefault(bool enabled, BlockMatcher matcher, IEnumerable<string> webAllowList, ILogger log)
    {
        ClearDenyDefaultRules(log);
        if (!enabled) return;

        var hosts = matcher.HostsForAllowResolve(400, webAllowList);
        var ips = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var h in hosts)
        {
            foreach (var ip in ResolvePublic(h, log))
                ips.Add(ip);
        }
        ips.RemoveWhere(IsNonPublic);

        const int chunk = 60;
        var ordered = ips.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
        var idx = 0;
        for (var i = 0; i < ordered.Count; i += chunk)
        {
            var part = ordered.Skip(i).Take(chunk).ToList();
            var name = DenyAllowPrefix + (idx++).ToString("D3");
            var remote = string.Join(",", part);
            RunNetsh(
                $"advfirewall firewall add rule name=\"{name}\" dir=out action=allow protocol=TCP remoteip={remote} remoteport=80,443 enable=yes profile=any",
                log);
        }

        RunNetsh(
            $"advfirewall firewall add rule name=\"{DenyRulePrefix}WEB\" dir=out action=block protocol=TCP remoteport=80,443 enable=yes profile=any",
            log);
        log.LogInformation("BlockTcpFilter: deny-default WFP (allow {AllowIps} IPs, block TCP 80/443)", ordered.Count);
    }

    public static void Clear(ILogger log)
    {
        lock (Gate)
        {
            Enabled = false;
            ClearRules(log);
            ClearDenyDefaultRules(log);
            ActiveIps.Clear();
            HostResolvedAt.Clear();
        }
    }

    private static void SyncFirewall(HashSet<string> want, ILogger log)
    {
        want.RemoveWhere(IsNonPublic);
        if (want.Count > MaxIps)
            want = want.Take(MaxIps).ToHashSet(StringComparer.OrdinalIgnoreCase);

        lock (Gate)
        {
            if (ActiveIps.SetEquals(want)) return;
            ActiveIps.Clear();
            foreach (var ip in want) ActiveIps.Add(ip);
            WriteFirewallSnapshot(ActiveIps, log);
        }
    }

    private static void WriteFirewallSnapshot(HashSet<string> ips, ILogger log)
    {
        ClearRules(log);
        if (ips.Count == 0) return;

        var ordered = ips.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
        const int chunk = 80;
        for (var i = 0; i < ordered.Count; i += chunk)
        {
            var part = ordered.Skip(i).Take(chunk).ToList();
            var name = RulePrefix + (i / chunk).ToString("D3");
            var remote = string.Join(",", part);
            RunNetsh($"advfirewall firewall add rule name=\"{name}\" dir=out action=block protocol=any remoteip={remote} enable=yes profile=any", log);
        }
        log.LogInformation("BlockTcpFilter: WFP/Firewall ALE outbound blocks applied ({Count} IPs)", ordered.Count);
    }

    private static void ClearRules(ILogger log) => ClearRulesByPrefix(RulePrefix, log, "ALE");

    private static void ClearDenyDefaultRules(ILogger log)
    {
        ClearRulesByPrefix(DenyAllowPrefix, log, "deny-default allow");
        ClearRulesByPrefix(DenyRulePrefix, log, "deny-default block");
    }

    private static void ClearRulesByPrefix(string prefix, ILogger log, string label)
    {
        try
        {
            var output = RunNetshCapture("advfirewall firewall show rule name=all");
            var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var line in output.Split('\n'))
            {
                var t = line.Trim();
                if (!t.StartsWith("Rule Name:", StringComparison.OrdinalIgnoreCase)
                    && !t.StartsWith("Nazwa reguły:", StringComparison.OrdinalIgnoreCase))
                    continue;
                var idx = t.IndexOf(':');
                if (idx < 0) continue;
                var name = t[(idx + 1)..].Trim();
                if (name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                    names.Add(name);
            }
            foreach (var n in names)
                RunNetsh($"advfirewall firewall delete rule name=\"{n}\"", log);
            if (names.Count > 0)
                log.LogInformation("BlockTcpFilter: cleared {Count} {Label} firewall rules", names.Count, label);
        }
        catch (Exception ex)
        {
            log.LogDebug(ex, "BlockTcpFilter: clear {Prefix} rules failed", prefix);
        }
    }

    private static List<string> ResolvePublic(string host, ILogger log)
    {
        var outIps = new List<string>();
        if (string.IsNullOrWhiteSpace(host)) return outIps;
        if (IPAddress.TryParse(host.Trim(), out var literal))
        {
            var s = NormalizeIp(literal);
            if (!IsNonPublic(s)) outIps.Add(s);
            return outIps;
        }
        try
        {
            foreach (var ip in QueryDnsA(host))
            {
                if (IsNonPublic(ip)) continue;
                outIps.Add(ip);
            }
        }
        catch (Exception ex)
        {
            log.LogDebug(ex, "BlockTcpFilter: DNS resolve failed for {Host}", host);
        }
        return outIps;
    }

    /// <summary>Minimal UDP DNS A lookup that ignores the local hosts file.</summary>
    private static List<string> QueryDnsA(string hostname)
    {
        var found = new List<string>();
        var labels = hostname.Trim('.').Split('.', StringSplitOptions.RemoveEmptyEntries);
        if (labels.Length == 0) return found;
        var buf = new List<byte>();
        var id = (ushort)Random.Shared.Next(1, 65535);
        buf.Add((byte)(id >> 8));
        buf.Add((byte)(id & 0xff));
        buf.Add(0x01); buf.Add(0x00); // recursion desired
        buf.Add(0x00); buf.Add(0x01); // qdcount
        buf.Add(0x00); buf.Add(0x00);
        buf.Add(0x00); buf.Add(0x00);
        buf.Add(0x00); buf.Add(0x00);
        foreach (var label in labels)
        {
            var bytes = Encoding.ASCII.GetBytes(label);
            if (bytes.Length > 63) return found;
            buf.Add((byte)bytes.Length);
            buf.AddRange(bytes);
        }
        buf.Add(0x00);
        buf.Add(0x00); buf.Add(0x01); // A
        buf.Add(0x00); buf.Add(0x01); // IN
        var query = buf.ToArray();

        foreach (var ep in Resolvers)
        {
            try
            {
                using var udp = new UdpClient();
                udp.Client.ReceiveTimeout = 2000;
                udp.Client.SendTimeout = 2000;
                udp.Connect(ep);
                udp.Send(query, query.Length);
                var remote = new IPEndPoint(IPAddress.Any, 0);
                var resp = udp.Receive(ref remote);
                if (resp.Length < 12) continue;
                var ancount = (resp[6] << 8) | resp[7];
                var pos = 12;
                while (pos < resp.Length && resp[pos] != 0) { pos += resp[pos] + 1; }
                pos += 5; // 0 + type + class
                for (var i = 0; i < ancount && pos + 12 <= resp.Length; i++)
                {
                    if ((resp[pos] & 0xc0) == 0xc0) pos += 2;
                    else
                    {
                        while (pos < resp.Length && resp[pos] != 0) { pos += resp[pos] + 1; }
                        pos++;
                    }
                    if (pos + 10 > resp.Length) break;
                    var type = (resp[pos] << 8) | resp[pos + 1];
                    var rdlen = (resp[pos + 8] << 8) | resp[pos + 9];
                    pos += 10;
                    if (type == 1 && rdlen == 4 && pos + 4 <= resp.Length)
                        found.Add($"{resp[pos]}.{resp[pos + 1]}.{resp[pos + 2]}.{resp[pos + 3]}");
                    pos += rdlen;
                }
                return found;
            }
            catch
            {
                /* try next resolver */
            }
        }
        return found;
    }

    private static string NormalizeIp(IPAddress a)
    {
        if (a.IsIPv4MappedToIPv6) a = a.MapToIPv4();
        return a.ToString();
    }

    private static bool IsNonPublic(string ip)
    {
        if (!IPAddress.TryParse(ip, out var a)) return true;
        if (IPAddress.IsLoopback(a)) return true;
        if (a.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = a.GetAddressBytes();
            if (b[0] == 10) return true;
            if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return true;
            if (b[0] == 192 && b[1] == 168) return true;
            if (b[0] == 169 && b[1] == 254) return true;
            if (b[0] == 127) return true;
        }
        if (a.AddressFamily == AddressFamily.InterNetworkV6)
        {
            var b = a.GetAddressBytes();
            if ((b[0] & 0xfe) == 0xfc) return true;
            if (b[0] == 0xfe && (b[1] & 0xc0) == 0x80) return true;
        }
        return false;
    }

    private static void RunNetsh(string args, ILogger log)
    {
        try
        {
            using var p = Process.Start(new ProcessStartInfo
            {
                FileName = "netsh",
                Arguments = args,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            });
            if (p is null) return;
            p.WaitForExit(15000);
            if (p.ExitCode != 0)
            {
                var err = p.StandardError.ReadToEnd();
                if (!string.IsNullOrWhiteSpace(err))
                    log.LogDebug("netsh {Args} → {Code}: {Err}", args, p.ExitCode, err.Trim());
            }
        }
        catch (Exception ex)
        {
            log.LogDebug(ex, "netsh failed: {Args}", args);
        }
    }

    private static string RunNetshCapture(string args)
    {
        try
        {
            using var p = Process.Start(new ProcessStartInfo
            {
                FileName = "netsh",
                Arguments = args,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = Encoding.GetEncoding(0),
            });
            if (p is null) return "";
            var output = p.StandardOutput.ReadToEnd();
            p.WaitForExit(30000);
            return output;
        }
        catch
        {
            return "";
        }
    }
}
