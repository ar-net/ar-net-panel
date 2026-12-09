using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Text;

namespace ArNet.Agent.Activity;

/// <summary>
/// Suffix DNS sinkhole for <c>*.domain</c> WWW blocks.
/// Hosts files cannot express wildcards; we install NRPT rules that send matching
/// names to 127.0.0.1 and answer A/AAAA with the LAN block-page IP.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class BlockDnsSinkhole : IDisposable
{
    private const string NrptDisplayPrefix = "ArNet-Block-";
    private const string NrptComment = "Ar-Net WWW wildcard block";
    private const string DnsPolicyConfigPath =
        @"HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
    private static readonly object Gate = new();
    private static BlockDnsSinkhole? Instance;
    private static readonly Mutex NrptMutex = CreateNrptMutex();

    private readonly ILogger _log;
    private readonly object _state = new();
    private UdpClient? _udp;
    private CancellationTokenSource? _cts;
    private Task? _loop;
    private IPAddress _sink = IPAddress.Loopback;
    private string[] _suffixes = Array.Empty<string>(); // e.g. "ar-net.info"
    private HashSet<string> _allows = new(StringComparer.OrdinalIgnoreCase);
    private string[] _upstream = Array.Empty<string>();

    private BlockDnsSinkhole(ILogger log) => _log = log;

    public static BlockDnsSinkhole GetOrCreate(ILogger log)
    {
        lock (Gate)
        {
            Instance ??= new BlockDnsSinkhole(log);
            return Instance;
        }
    }

    /// <summary>
    /// <paramref name="suffixes"/> are apex domains for <c>*.apex</c> rules (no leading dot).
    /// </summary>
    public void Apply(IEnumerable<string> suffixes, IEnumerable<string> allowHosts, string sinkIpv4, ILogger log)
    {
        var list = suffixes
            .Select(NormalizeSuffix)
            .Where(s => s.Length > 0)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(s => s, StringComparer.OrdinalIgnoreCase)
            .ToArray();
        var allows = new HashSet<string>(
            allowHosts.Select(a => a.Trim().Trim('.').ToLowerInvariant()).Where(a => a.Length > 0),
            StringComparer.OrdinalIgnoreCase);
        if (!IPAddress.TryParse(sinkIpv4, out var sink) || IPAddress.IsLoopback(sink))
            sink = IPAddress.Parse(BlockSinkhole.ResolveIpv4());

        lock (_state)
        {
            var same =
                _suffixes.SequenceEqual(list, StringComparer.OrdinalIgnoreCase)
                && _allows.SetEquals(allows)
                && _sink.Equals(sink)
                && _udp is not null;
            if (same) return;

            StopLocked();
            _suffixes = list;
            _allows = allows;
            _sink = sink;
            if (list.Length == 0)
            {
                ClearNrptRules(log);
                return;
            }

            _upstream = ResolveUpstreamDns();
            if (!StartDnsLocked(log))
                return;
            InstallNrptRules(list, log);
            FlushDnsCache();
            log.LogInformation("BlockDnsSinkhole: {Count} suffix rule(s), sink {Sink}", list.Length, sink);
        }
    }

    public void Clear(ILogger log)
    {
        lock (_state)
        {
            StopLocked();
            _suffixes = Array.Empty<string>();
            _allows.Clear();
            ClearNrptRules(log);
            FlushDnsCache();
        }
    }

    private bool StartDnsLocked(ILogger log)
    {
        try
        {
            var udp = new UdpClient(AddressFamily.InterNetwork);
            udp.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            udp.Client.Bind(new IPEndPoint(IPAddress.Loopback, 53));
            _udp = udp;
            _cts = new CancellationTokenSource();
            var ct = _cts.Token;
            _loop = Task.Run(() => RecvLoop(udp, ct), ct);
            return true;
        }
        catch (Exception ex)
        {
            log.LogWarning(ex, "BlockDnsSinkhole: cannot bind 127.0.0.1:53 — wildcard WWW blocks will be limited to hosts file");
            _udp = null;
            return false;
        }
    }

    private void StopLocked()
    {
        try { _cts?.Cancel(); } catch { /* ignore */ }
        try { _udp?.Close(); } catch { /* ignore */ }
        _udp = null;
        _cts = null;
        _loop = null;
    }

    private async Task RecvLoop(UdpClient udp, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var r = await udp.ReceiveAsync(ct).ConfigureAwait(false);
                _ = Task.Run(() => HandleQuery(udp, r), CancellationToken.None);
            }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            catch (SocketException) { break; }
            catch (Exception ex)
            {
                _log.LogDebug(ex, "BlockDnsSinkhole recv");
            }
        }
    }

    private void HandleQuery(UdpClient udp, UdpReceiveResult r)
    {
        try
        {
            var req = r.Buffer;
            if (req.Length < 12) return;
            if (!TryReadQuestion(req, out var name, out var qtype, out var qclass, out var qEnd))
                return;

            string[] suffixes;
            HashSet<string> allows;
            IPAddress sink;
            string[] upstream;
            lock (_state)
            {
                suffixes = _suffixes;
                allows = _allows;
                sink = _sink;
                upstream = _upstream;
            }

            var host = name.Trim('.').ToLowerInvariant();
            if (allows.Contains(host) || AllowsSuffix(host, allows))
            {
                Forward(udp, r, req, upstream);
                return;
            }

            if (!MatchesSuffix(host, suffixes))
            {
                // NRPT should only send matching names here; answer NXDOMAIN for safety.
                var nx = BuildResponse(req, qEnd, name, qtype, qclass, null, nxDomain: true);
                udp.Send(nx, nx.Length, r.RemoteEndPoint);
                return;
            }

            // A → sink IPv4; AAAA → empty NOERROR (force v4); others NXDOMAIN-ish NOERROR empty
            byte[]? rdata = null;
            if (qtype == 1) // A
                rdata = sink.GetAddressBytes();
            else if (qtype == 28) // AAAA — no v6 sink; NOERROR empty so clients fall back to A
                rdata = null;

            var resp = BuildResponse(req, qEnd, name, qtype, qclass, rdata, nxDomain: false);
            udp.Send(resp, resp.Length, r.RemoteEndPoint);
        }
        catch (Exception ex)
        {
            _log.LogDebug(ex, "BlockDnsSinkhole handle");
        }
    }

    private static void Forward(UdpClient udp, UdpReceiveResult r, byte[] req, string[] upstream)
    {
        foreach (var server in upstream)
        {
            try
            {
                using var fwd = new UdpClient();
                fwd.Client.ReceiveTimeout = 2000;
                fwd.Client.SendTimeout = 2000;
                var ep = new IPEndPoint(IPAddress.Parse(server), 53);
                fwd.Send(req, req.Length, ep);
                var remote = new IPEndPoint(IPAddress.Any, 0);
                var resp = fwd.Receive(ref remote);
                udp.Send(resp, resp.Length, r.RemoteEndPoint);
                return;
            }
            catch
            {
                /* try next upstream */
            }
        }
    }

    private static bool MatchesSuffix(string host, string[] suffixes)
    {
        foreach (var s in suffixes)
        {
            if (host.Equals(s, StringComparison.OrdinalIgnoreCase)) return true;
            if (host.EndsWith("." + s, StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }

    private static bool AllowsSuffix(string host, HashSet<string> allows)
    {
        foreach (var a in allows)
        {
            if (a.StartsWith("*.", StringComparison.Ordinal))
            {
                var s = a[2..];
                if (host.Equals(s, StringComparison.OrdinalIgnoreCase) ||
                    host.EndsWith("." + s, StringComparison.OrdinalIgnoreCase))
                    return true;
            }
        }
        return false;
    }

    private static string NormalizeSuffix(string raw)
    {
        var h = (raw ?? "").Trim().ToLowerInvariant();
        h = h.Replace("https://", "").Replace("http://", "");
        var slash = h.IndexOf('/');
        if (slash >= 0) h = h[..slash];
        h = h.Trim('.');
        if (h.StartsWith("*.")) h = h[2..];
        else if (h.StartsWith('*')) h = h.TrimStart('*').TrimStart('.');
        if (h.Length == 0 || h.Length > 253) return "";
        for (var i = 0; i < h.Length; i++)
        {
            var c = h[i];
            if (!(char.IsAsciiLetterOrDigit(c) || c is '.' or '-')) return "";
        }
        return h;
    }

    private static string[] ResolveUpstreamDns()
    {
        try
        {
            return NetworkInterfaceDnsServers()
                .Where(ip => ip != "127.0.0.1" && ip != "::1")
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Take(3)
                .ToArray();
        }
        catch
        {
            return new[] { "1.1.1.1", "8.8.8.8" };
        }
    }

    private static IEnumerable<string> NetworkInterfaceDnsServers()
    {
        foreach (var nic in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != System.Net.NetworkInformation.OperationalStatus.Up) continue;
            var props = nic.GetIPProperties();
            foreach (var d in props.DnsAddresses)
            {
                if (d.AddressFamily == AddressFamily.InterNetwork)
                    yield return d.ToString();
            }
        }
    }

    private static void InstallNrptRules(string[] suffixes, ILogger log)
    {
        // Apex + www are already pinned in the hosts file by BlockEnforcer.
        // Only install a single leading-dot suffix NRPT rule per domain (subdomains).
        // Triple Add-DnsClientNrptRule (suffix/apex/www) previously left 12 corrupt
        // DnsPolicyConfig keys on MAPY (Event 1023 / 0x57) after OTA re-enroll.
        var sb = new StringBuilder();
        sb.AppendLine(ClearNrptRegistryScript());
        sb.AppendLine("$ErrorActionPreference = 'Stop'");
        sb.AppendLine($"$root = '{DnsPolicyConfigPath}'");
        sb.AppendLine("if (-not (Test-Path $root)) { New-Item -Path $root -Force | Out-Null }");
        foreach (var s in suffixes)
        {
            var display = NrptDisplayPrefix + s.Replace('.', '-');
            var ns = "." + s;
            sb.AppendLine("$guid = [guid]::NewGuid().ToString('B').ToUpperInvariant()");
            sb.AppendLine("$path = Join-Path $root $guid");
            sb.AppendLine("New-Item -Path $path -Force | Out-Null");
            sb.AppendLine("New-ItemProperty -Path $path -Name Version -PropertyType DWord -Value 2 -Force | Out-Null");
            // ConfigOptions 0x8 = GenericDNSServers only (no DA/IPsec).
            sb.AppendLine("New-ItemProperty -Path $path -Name ConfigOptions -PropertyType DWord -Value 8 -Force | Out-Null");
            sb.AppendLine($"New-ItemProperty -Path $path -Name Name -PropertyType MultiString -Value @('{EscapePs(ns)}') -Force | Out-Null");
            sb.AppendLine("New-ItemProperty -Path $path -Name GenericDNSServers -PropertyType String -Value '127.0.0.1' -Force | Out-Null");
            sb.AppendLine($"New-ItemProperty -Path $path -Name DisplayName -PropertyType String -Value '{EscapePs(display)}' -Force | Out-Null");
            sb.AppendLine($"New-ItemProperty -Path $path -Name Comment -PropertyType String -Value '{EscapePs(NrptComment)}' -Force | Out-Null");
        }
        sb.AppendLine(VerifyOrWipeScript());
        RunPsFile(sb.ToString(), log);
    }

    private static void ClearNrptRules(ILogger log) => RunPsFile(ClearNrptRegistryScript(), log);

    /// <summary>
    /// Registry clear is required when Get-DnsClientNrptRule already fails (Event 1023 / 0x57):
    /// the PowerShell remove pipeline cannot read corrupt keys. Orphan keys without a readable
    /// DisplayName used to survive an ArNet-only filter and kept DNS broken — wipe the whole
    /// DnsPolicyConfig tree (WWW sinkhole hosts must not share NRPT with DirectAccess).
    /// </summary>
    private static string ClearNrptRegistryScript() =>
        "$ErrorActionPreference = 'Continue'\n" +
        $"$root = '{DnsPolicyConfigPath}'\n" +
        "if (Test-Path $root) {\n" +
        "  Get-ChildItem $root -ErrorAction SilentlyContinue | ForEach-Object {\n" +
        "    Remove-Item $_.PSPath -Recurse -Force -ErrorAction SilentlyContinue\n" +
        "  }\n" +
        "}\n" +
        "try {\n" +
        "  Get-DnsClientNrptRule -ErrorAction Stop |\n" +
        "    Where-Object { $_.DisplayName -like 'ArNet-Block-*' -or $_.Comment -eq 'Ar-Net WWW wildcard block' } |\n" +
        "    Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue\n" +
        "} catch { }\n";

    private static string VerifyOrWipeScript() =>
        "try {\n" +
        "  $null = Get-DnsClientNrptRule -ErrorAction Stop\n" +
        "} catch {\n" +
        "  # Unreadable table (Event 1023) → full wipe rather than leave DNS broken.\n" +
        ClearNrptRegistryScript() +
        "  ipconfig /flushdns | Out-Null\n" +
        "}\n";

    private static void FlushDnsCache()
    {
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

    private static void RunPsFile(string script, ILogger log)
    {
        var owned = false;
        try
        {
            try { owned = NrptMutex.WaitOne(30_000); }
            catch (AbandonedMutexException) { owned = true; }
            if (!owned)
            {
                log.LogWarning("BlockDnsSinkhole: NRPT mutex timeout — skipping this apply");
                return;
            }

            var tmp = Path.Combine(Path.GetTempPath(), "arnet-nrpt-" + Guid.NewGuid().ToString("N") + ".ps1");
            try
            {
                // UTF-8 without BOM: BOM can corrupt the first token and leave DnsPolicyConfig half-written.
                File.WriteAllText(tmp, script, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
                using var p = Process.Start(new ProcessStartInfo
                {
                    FileName = "powershell.exe",
                    Arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"" + tmp + "\"",
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                });
                if (p is null) return;
                p.WaitForExit(30_000);
                if (p.ExitCode != 0)
                {
                    var err = "";
                    try { err = p.StandardError.ReadToEnd(); } catch { /* ignore */ }
                    log.LogWarning("BlockDnsSinkhole PS exit {Code}: {Err}", p.ExitCode, Trunc(err, 400));
                }
            }
            catch (Exception ex)
            {
                log.LogWarning(ex, "BlockDnsSinkhole PS");
            }
            finally
            {
                try { File.Delete(tmp); } catch { /* ignore */ }
            }
        }
        finally
        {
            if (owned)
            {
                try { NrptMutex.ReleaseMutex(); } catch { /* ignore */ }
            }
        }
    }

    private static Mutex CreateNrptMutex()
    {
        try { return new Mutex(false, @"Global\ArNetAgent-NRPT"); }
        catch { return new Mutex(false); }
    }

    private static string EscapePs(string s) => s.Replace("'", "''");

    private static string Trunc(string s, int n) =>
        string.IsNullOrEmpty(s) ? "" : (s.Length <= n ? s : s[..n]);

    private static bool TryReadQuestion(byte[] req, out string name, out ushort qtype, out ushort qclass, out int qEnd)
    {
        name = "";
        qtype = 0;
        qclass = 0;
        qEnd = 0;
        var qd = (req[4] << 8) | req[5];
        if (qd < 1) return false;
        var i = 12;
        var sb = new StringBuilder();
        while (i < req.Length)
        {
            var len = req[i++];
            if (len == 0) break;
            if ((len & 0xC0) == 0xC0)
            {
                // compression in question is rare; abort
                return false;
            }
            if (i + len > req.Length) return false;
            if (sb.Length > 0) sb.Append('.');
            sb.Append(Encoding.ASCII.GetString(req, i, len));
            i += len;
        }
        if (i + 4 > req.Length) return false;
        qtype = (ushort)((req[i] << 8) | req[i + 1]);
        qclass = (ushort)((req[i + 2] << 8) | req[i + 3]);
        qEnd = i + 4;
        name = sb.ToString();
        return name.Length > 0;
    }

    private static byte[] BuildResponse(byte[] req, int qEnd, string name, ushort qtype, ushort qclass, byte[]? rdata, bool nxDomain)
    {
        // Copy header + question; set QR/RA; ANCOUNT 0 or 1.
        var hasAnswer = rdata is { Length: > 0 } && !nxDomain;
        var ansLen = hasAnswer ? (2 + 2 + 2 + 4 + 2 + rdata!.Length) : 0; // ptr + type + class + ttl + rdlen + rdata
        // Actually name as pointer 0xC00C
        var resp = new byte[qEnd + ansLen];
        Buffer.BlockCopy(req, 0, resp, 0, qEnd);
        // Flags: QR=1, AA=1, RD copy, RA=1
        resp[2] = (byte)(0x80 | 0x04 | (req[2] & 0x01)); // QR + AA + RD
        resp[3] = (byte)(0x80 | (nxDomain ? 0x03 : 0x00)); // RA + RCODE
        resp[6] = 0;
        resp[7] = (byte)(hasAnswer ? 1 : 0); // ANCOUNT
        resp[8] = 0; resp[9] = 0; // NSCOUNT
        resp[10] = 0; resp[11] = 0; // ARCOUNT
        if (!hasAnswer) return resp;

        var o = qEnd;
        resp[o++] = 0xC0; resp[o++] = 0x0C; // pointer to QNAME
        resp[o++] = (byte)(qtype >> 8); resp[o++] = (byte)qtype;
        resp[o++] = (byte)(qclass >> 8); resp[o++] = (byte)qclass;
        // TTL 60s
        resp[o++] = 0; resp[o++] = 0; resp[o++] = 0; resp[o++] = 60;
        resp[o++] = (byte)(rdata!.Length >> 8); resp[o++] = (byte)rdata.Length;
        Buffer.BlockCopy(rdata, 0, resp, o, rdata.Length);
        return resp;
    }

    public void Dispose()
    {
        lock (_state) StopLocked();
    }
}
