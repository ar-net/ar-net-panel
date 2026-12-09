using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.Json;
using Lextm.SharpSnmpLib.Messaging;

namespace ArNet.Agent.Network;

/// <summary>
/// Site network probe: ICMP ping, TCP port checks, lightweight SNMP GET (sysDescr),
/// and reverse-DNS hostname resolution for discovered hosts.
/// Targets come from the signed command payload (CIDR sweep from the panel).
/// </summary>
public static class NetworkProbe
{
    private const int MaxParallel = 48;

    public static async Task<(bool ok, string log, Dictionary<string, object?>? details)> RunAsync(JsonElement payload, CancellationToken ct)
    {
        if (!payload.TryGetProperty("targets", out var targets) || targets.ValueKind != JsonValueKind.Array)
            return (false, "payload.targets wymagane", null);

        var list = targets.EnumerateArray().ToList();
        var results = new Dictionary<string, object?>[list.Count];
        var hostnames = new ConcurrentDictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        using var gate = new SemaphoreSlim(MaxParallel, MaxParallel);
        var tasks = new List<Task>(list.Count);
        for (var i = 0; i < list.Count; i++)
        {
            var idx = i;
            var t = list[i];
            tasks.Add(Task.Run(async () =>
            {
                await gate.WaitAsync(ct).ConfigureAwait(false);
                try
                {
                    ct.ThrowIfCancellationRequested();
                    var host = t.TryGetProperty("host", out var h) ? h.GetString() ?? "" : "";
                    var kind = (t.TryGetProperty("kind", out var k) ? k.GetString() ?? "icmp" : "icmp").Trim().ToLowerInvariant();
                    if (string.IsNullOrWhiteSpace(host))
                    {
                        results[idx] = new Dictionary<string, object?> { ["host"] = host, ["kind"] = kind, ["ok"] = false, ["message"] = "empty host" };
                        return;
                    }
                    // value_kind/gauge/string from OID profiles must never be treated as check kind.
                    if (kind is "gauge" or "string" or "counter" or "enum")
                        kind = t.TryGetProperty("oid", out _) ? "snmp_oid" : "icmp";
                    Dictionary<string, object?> row = kind switch
                    {
                        "tcp_port" => await TcpCheckAsync(host, t.TryGetProperty("port", out var p) ? p.GetInt32() : 0, ct).ConfigureAwait(false),
                        "http" => await HttpCheckAsync(host, t, ct).ConfigureAwait(false),
                        "snmp" or "snmp_oid" => await SnmpGetAsync(host, t, ct).ConfigureAwait(false),
                        _ => await PingAsync(host, ct).ConfigureAwait(false),
                    };
                    row["host"] = host;
                    row["kind"] = kind;
                    if (t.TryGetProperty("check_id", out var cid) && cid.ValueKind == JsonValueKind.String)
                        row["check_id"] = cid.GetString();
                    if (row.TryGetValue("ok", out var okObj) && okObj is true)
                    {
                        var resolved = await ResolveHostnameCachedAsync(host, hostnames, ct).ConfigureAwait(false);
                        if (!string.IsNullOrEmpty(resolved))
                            row["hostname"] = resolved;
                    }
                    results[idx] = row;
                }
                finally
                {
                    gate.Release();
                }
            }, ct));
        }
        await Task.WhenAll(tasks).ConfigureAwait(false);

        var final = results.Where(r => r is not null).Cast<Dictionary<string, object?>>().ToList();
        var up = final.Count(r => r.TryGetValue("ok", out var o) && o is true);
        var named = final.Count(r => r.TryGetValue("hostname", out var hn) && hn is string s && !string.IsNullOrWhiteSpace(s));
        return (true, $"sprawdzono {final.Count}, up={up}, hostnames={named}", new Dictionary<string, object?> { ["results"] = final, ["up"] = up, ["total"] = final.Count, ["hostnames"] = named });
    }

    /// <summary>PTR / reverse DNS once per IP (shared across parallel checks).</summary>
    private static async Task<string?> ResolveHostnameCachedAsync(string host, ConcurrentDictionary<string, string?> cache, CancellationToken ct)
    {
        if (cache.TryGetValue(host, out var cached))
            return cached;
        var resolved = await TryResolveHostnameAsync(host, ct).ConfigureAwait(false);
        cache.TryAdd(host, resolved);
        return resolved;
    }

    private static async Task<string?> TryResolveHostnameAsync(string host, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(host)) return null;
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromMilliseconds(900));
            var entry = await Dns.GetHostEntryAsync(host, cts.Token).ConfigureAwait(false);
            var name = (entry.HostName ?? "").Trim().TrimEnd('.');
            if (string.IsNullOrEmpty(name)) return null;
            if (IPAddress.TryParse(name, out _)) return null;
            if (string.Equals(name, host, StringComparison.OrdinalIgnoreCase)) return null;
            return name;
        }
        catch
        {
            return null;
        }
    }

    private static async Task<Dictionary<string, object?>> PingAsync(string host, CancellationToken ct)
    {
        const int samples = 4;
        try
        {
            using var ping = new Ping();
            var latencies = new List<double>(samples);
            var lastStatus = IPStatus.Unknown;
            for (var i = 0; i < samples; i++)
            {
                ct.ThrowIfCancellationRequested();
                var reply = await ping.SendPingAsync(host, 1200).WaitAsync(ct).ConfigureAwait(false);
                lastStatus = reply.Status;
                if (reply.Status == IPStatus.Success)
                    latencies.Add(reply.RoundtripTime);
                if (i + 1 < samples)
                    await Task.Delay(40, ct).ConfigureAwait(false);
            }
            var lost = samples - latencies.Count;
            var lossPct = samples > 0 ? (100.0 * lost / samples) : 100.0;
            var ok = latencies.Count > 0;
            double? avg = ok ? latencies.Average() : null;
            return new Dictionary<string, object?>
            {
                ["ok"] = ok,
                ["latency_ms"] = avg,
                ["packet_loss_pct"] = lossPct,
                ["packets_sent"] = samples,
                ["packets_lost"] = lost,
                ["message"] = ok
                    ? $"avg {avg:0}ms · loss {lossPct:0}%"
                    : lastStatus.ToString(),
            };
        }
        catch (Exception ex)
        {
            return new Dictionary<string, object?>
            {
                ["ok"] = false,
                ["packet_loss_pct"] = 100.0,
                ["packets_sent"] = samples,
                ["packets_lost"] = samples,
                ["message"] = ex.Message,
            };
        }
    }

    private static async Task<Dictionary<string, object?>> TcpCheckAsync(string host, int port, CancellationToken ct)
    {
        if (port is < 1 or > 65535)
            return new Dictionary<string, object?> { ["ok"] = false, ["message"] = "zły port" };
        var sw = Stopwatch.StartNew();
        try
        {
            using var client = new TcpClient();
            using var reg = ct.Register(() => { try { client.Dispose(); } catch { /* ignore */ } });
            var connect = client.ConnectAsync(host, port);
            var done = await Task.WhenAny(connect, Task.Delay(1500, CancellationToken.None)).ConfigureAwait(false);
            if (done != connect || !client.Connected)
                return new Dictionary<string, object?> { ["ok"] = false, ["latency_ms"] = sw.Elapsed.TotalMilliseconds, ["message"] = "timeout/refused", ["port"] = port };
            await connect.ConfigureAwait(false);
            return new Dictionary<string, object?> { ["ok"] = true, ["latency_ms"] = sw.Elapsed.TotalMilliseconds, ["port"] = port, ["message"] = "open" };
        }
        catch (Exception ex)
        {
            return new Dictionary<string, object?> { ["ok"] = false, ["message"] = ex.Message, ["port"] = port };
        }
    }

    private static async Task<Dictionary<string, object?>> HttpCheckAsync(string host, JsonElement t, CancellationToken ct)
    {
        var url = t.TryGetProperty("url", out var u) ? u.GetString() ?? "" : "";
        if (string.IsNullOrWhiteSpace(url))
        {
            var port = t.TryGetProperty("port", out var p) ? p.GetInt32() : 80;
            url = $"http://{host}:{port}/";
        }
        var sw = Stopwatch.StartNew();
        try
        {
            using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(4) };
            using var resp = await http.GetAsync(url, ct).ConfigureAwait(false);
            var code = (int)resp.StatusCode;
            var ok = code is >= 200 and < 400;
            return new Dictionary<string, object?>
            {
                ["ok"] = ok,
                ["latency_ms"] = sw.Elapsed.TotalMilliseconds,
                ["message"] = $"HTTP {code}",
                ["url"] = url,
            };
        }
        catch (Exception ex)
        {
            return new Dictionary<string, object?>
            {
                ["ok"] = false,
                ["latency_ms"] = sw.Elapsed.TotalMilliseconds,
                ["message"] = ex.Message,
                ["url"] = url,
            };
        }
    }

    private static async Task<Dictionary<string, object?>> SnmpGetAsync(string host, JsonElement t, CancellationToken ct)
    {
        var version = t.TryGetProperty("version", out var verEl)
            ? (verEl.ValueKind == JsonValueKind.Number ? verEl.GetInt32().ToString() : verEl.GetString() ?? "2c")
            : "2c";
        var hasV3User = t.TryGetProperty("username", out var userEl) && !string.IsNullOrWhiteSpace(userEl.GetString());
        if (version is "3" or "v3" || hasV3User)
            return await SnmpV3GetAsync(host, t, ct).ConfigureAwait(false);

        var community = t.TryGetProperty("community", out var c) ? c.GetString() ?? "public" : "public";
        var port = t.TryGetProperty("port", out var p) ? p.GetInt32() : 161;
        try
        {
            var oidList = new List<int[]>();
            if (t.TryGetProperty("oids", out var oidsEl) && oidsEl.ValueKind == JsonValueKind.Array)
            {
                foreach (var o in oidsEl.EnumerateArray())
                {
                    var s = o.ValueKind == JsonValueKind.String ? o.GetString() : o.ToString();
                    var parsed = ParseOid(s);
                    if (parsed is { Length: > 2 }) oidList.Add(parsed);
                }
            }
            else if (t.TryGetProperty("oid", out var oidOne))
            {
                var s = oidOne.ValueKind == JsonValueKind.String ? oidOne.GetString() : oidOne.ToString();
                var parsed = ParseOid(s);
                if (parsed is { Length: > 2 }) oidList.Add(parsed);
            }
            if (oidList.Count == 0)
            {
                // Default light inventory: sysDescr + sysUpTime + ifNumber
                oidList.Add(new[] { 1, 3, 6, 1, 2, 1, 1, 1, 0 });
                oidList.Add(new[] { 1, 3, 6, 1, 2, 1, 1, 3, 0 });
                oidList.Add(new[] { 1, 3, 6, 1, 2, 1, 2, 1, 0 });
            }
            using var udp = new UdpClient();
            string? descr = null;
            string? uptime = null;
            string? ifNumber = null;
            var values = new Dictionary<string, string>();
            for (var oi = 0; oi < oidList.Count && oi < 12; oi++)
            {
                var packet = BuildSnmpGet(community, oidList[oi]);
                await udp.SendAsync(packet, packet.Length, host, port).ConfigureAwait(false);
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                cts.CancelAfter(2000);
                var resp = await udp.ReceiveAsync(cts.Token).ConfigureAwait(false);
                // Prefer varbind value (skip community OctetString at start of SNMPv2c packet).
                var text = TryExtractSnmpValue(resp.Buffer, community) ?? "";
                var key = string.Join(".", oidList[oi]);
                values[key] = text;
                if (oi == 0 && descr is null) descr = text;
                if (key is "1.3.6.1.2.1.1.1.0") descr = text;
                if (key is "1.3.6.1.2.1.1.3.0") uptime = text;
                if (key is "1.3.6.1.2.1.2.1.0") ifNumber = text;
            }
            var ok = values.Values.Any(v => !string.IsNullOrEmpty(v) && !string.Equals(v, community, StringComparison.Ordinal));
            // For single-OID snmp_oid checks, message must be the OID value (toner level etc.).
            string? msg = null;
            if (oidList.Count == 1 && values.Count > 0)
                msg = values.Values.FirstOrDefault();
            if (string.IsNullOrEmpty(msg) || string.Equals(msg, community, StringComparison.Ordinal))
                msg = descr;
            if (string.IsNullOrEmpty(msg) || string.Equals(msg, community, StringComparison.Ordinal))
                msg = values.Count > 0
                    ? string.Join("; ", values.Where(kv => !string.Equals(kv.Value, community, StringComparison.Ordinal))
                        .Select(kv => kv.Key + "=" + kv.Value).Take(4))
                    : null;
            if (string.Equals(descr, community, StringComparison.Ordinal))
                descr = null;
            return new Dictionary<string, object?>
            {
                ["ok"] = ok,
                ["message"] = string.IsNullOrEmpty(msg) ? (ok ? "sysUpTime=" + uptime : "brak odpowiedzi SNMP") : msg,
                ["sysdescr"] = descr ?? "",
                ["sysuptime"] = uptime ?? "",
                ["if_number"] = ifNumber ?? "",
                ["oids"] = values,
            };
        }
        catch (Exception ex)
        {
            return new Dictionary<string, object?> { ["ok"] = false, ["message"] = ex.Message };
        }
    }

    /// <summary>SNMPv3 GET via SharpSnmpLib (authNoPriv / authPriv).</summary>
    private static Task<Dictionary<string, object?>> SnmpV3GetAsync(string host, JsonElement t, CancellationToken ct) =>
        Task.Run(() => SnmpV3GetSync(host, t), ct);

    private static Dictionary<string, object?> SnmpV3GetSync(string host, JsonElement t)
    {
        try
        {
            var username = t.TryGetProperty("username", out var u) ? u.GetString() ?? "" : "";
            if (string.IsNullOrWhiteSpace(username))
                return new Dictionary<string, object?> { ["ok"] = false, ["message"] = "SNMPv3 wymaga username" };

            var port = t.TryGetProperty("port", out var p) && p.ValueKind == JsonValueKind.Number ? p.GetInt32() : 161;
            var authProto = t.TryGetProperty("auth_protocol", out var ap) ? (ap.GetString() ?? "SHA").ToUpperInvariant() : "SHA";
            var privProto = t.TryGetProperty("priv_protocol", out var pp) ? (pp.GetString() ?? "AES").ToUpperInvariant() : "AES";
            var authPass = t.TryGetProperty("auth_passphrase", out var aph) ? aph.GetString() ?? "" : "";
            var privPass = t.TryGetProperty("priv_passphrase", out var pph) ? pph.GetString() ?? "" : "";
            var secLevel = t.TryGetProperty("security_level", out var sl) ? (sl.GetString() ?? "authPriv") : "authPriv";

            var oidStrings = new List<string>();
            if (t.TryGetProperty("oids", out var oidsEl) && oidsEl.ValueKind == JsonValueKind.Array)
            {
                foreach (var o in oidsEl.EnumerateArray())
                {
                    var s = o.ValueKind == JsonValueKind.String ? o.GetString() : o.ToString();
                    if (!string.IsNullOrWhiteSpace(s)) oidStrings.Add(s!.Trim().TrimStart('.'));
                }
            }
            else if (t.TryGetProperty("oid", out var oidOne))
            {
                var s = oidOne.ValueKind == JsonValueKind.String ? oidOne.GetString() : oidOne.ToString();
                if (!string.IsNullOrWhiteSpace(s)) oidStrings.Add(s!.Trim().TrimStart('.'));
            }
            if (oidStrings.Count == 0)
            {
                oidStrings.Add("1.3.6.1.2.1.1.1.0");
                oidStrings.Add("1.3.6.1.2.1.1.3.0");
                oidStrings.Add("1.3.6.1.2.1.2.1.0");
            }

            if (!System.Net.IPAddress.TryParse(host, out var ip))
            {
                var addrs = System.Net.Dns.GetHostAddresses(host);
                ip = addrs.FirstOrDefault() ?? throw new InvalidOperationException("nie można rozwiązać hosta");
            }
            var endpoint = new System.Net.IPEndPoint(ip, port);

            Lextm.SharpSnmpLib.Security.IAuthenticationProvider auth = authProto switch
            {
                "MD5" => new Lextm.SharpSnmpLib.Security.MD5AuthenticationProvider(new Lextm.SharpSnmpLib.OctetString(authPass)),
                "SHA256" or "SHA-256" => new Lextm.SharpSnmpLib.Security.SHA256AuthenticationProvider(new Lextm.SharpSnmpLib.OctetString(authPass)),
                _ => new Lextm.SharpSnmpLib.Security.SHA1AuthenticationProvider(new Lextm.SharpSnmpLib.OctetString(authPass)),
            };

            Lextm.SharpSnmpLib.Security.IPrivacyProvider privacy;
            if (string.Equals(secLevel, "authNoPriv", StringComparison.OrdinalIgnoreCase) || string.IsNullOrEmpty(privPass))
            {
                privacy = new Lextm.SharpSnmpLib.Security.DefaultPrivacyProvider(auth);
            }
            else
            {
                privacy = privProto switch
                {
                    "DES" => new Lextm.SharpSnmpLib.Security.DESPrivacyProvider(new Lextm.SharpSnmpLib.OctetString(privPass), auth),
                    _ => new Lextm.SharpSnmpLib.Security.AESPrivacyProvider(new Lextm.SharpSnmpLib.OctetString(privPass), auth), // AES-128
                };
            }

            var discovery = Messenger.GetNextDiscovery(Lextm.SharpSnmpLib.SnmpType.GetRequestPdu);
            var report = discovery.GetResponse(3000, endpoint);
            var variables = oidStrings.Take(12).Select(o => new Lextm.SharpSnmpLib.Variable(new Lextm.SharpSnmpLib.ObjectIdentifier(o))).ToList();
            // SharpSnmpLib has no Messenger.Get overload for v3 — use GetRequestMessage + discovery report.
            var request = new GetRequestMessage(
                Lextm.SharpSnmpLib.VersionCode.V3,
                Messenger.NextMessageId,
                Messenger.NextRequestId,
                new Lextm.SharpSnmpLib.OctetString(username),
                Lextm.SharpSnmpLib.OctetString.Empty,
                variables,
                privacy,
                Messenger.MaxMessageSize,
                report);
            var reply = request.GetResponse(4000, endpoint);
            var result = reply.Pdu().Variables;

            var values = new Dictionary<string, string>();
            string? descr = null, uptime = null, ifNumber = null;
            foreach (var v in result)
            {
                var key = v.Id.ToString();
                var text = v.Data?.ToString() ?? "";
                values[key] = text;
                if (key is "1.3.6.1.2.1.1.1.0") descr = text;
                if (key is "1.3.6.1.2.1.1.3.0") uptime = text;
                if (key is "1.3.6.1.2.1.2.1.0") ifNumber = text;
            }
            var ok = values.Values.Any(x => !string.IsNullOrEmpty(x));
            return new Dictionary<string, object?>
            {
                ["ok"] = ok,
                ["message"] = descr ?? (ok ? string.Join("; ", values.Select(kv => kv.Key + "=" + kv.Value).Take(4)) : "brak odpowiedzi SNMPv3"),
                ["sysdescr"] = descr ?? "",
                ["sysuptime"] = uptime ?? "",
                ["if_number"] = ifNumber ?? "",
                ["oids"] = values,
                ["snmp_version"] = 3,
            };
        }
        catch (Exception ex)
        {
            return new Dictionary<string, object?> { ["ok"] = false, ["message"] = "SNMPv3: " + ex.Message, ["snmp_version"] = 3 };
        }
    }

    private static int[]? ParseOid(string? s)
    {
        if (string.IsNullOrWhiteSpace(s)) return null;
        s = s.Trim().TrimStart('.');
        var parts = s.Split('.', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var list = new List<int>(parts.Length);
        foreach (var p in parts)
        {
            if (!int.TryParse(p, out var n) || n < 0) return null;
            list.Add(n);
        }
        return list.Count >= 2 ? list.ToArray() : null;
    }

    /// <summary>Run scheduled service checks (payload.checks[] with check_id).</summary>
    public static async Task<(bool ok, string log, Dictionary<string, object?>? details)> RunChecksAsync(JsonElement payload, CancellationToken ct)
    {
        if (!payload.TryGetProperty("checks", out var checks) || checks.ValueKind != JsonValueKind.Array)
            return (false, "payload.checks wymagane", null);
        // Reuse probe runner by wrapping checks as targets.
        using var doc = JsonDocument.Parse(JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            ["targets"] = checks.EnumerateArray().Select(c =>
            {
                var d = new Dictionary<string, object?>();
                foreach (var p in c.EnumerateObject())
                    d[p.Name] = p.Value.ValueKind switch
                    {
                        JsonValueKind.String => p.Value.GetString(),
                        JsonValueKind.Number => p.Value.TryGetInt32(out var i) ? i : p.Value.GetDouble(),
                        JsonValueKind.True => true,
                        JsonValueKind.False => false,
                        _ => p.Value.GetRawText(),
                    };
                return d;
            }).ToList(),
        }));
        return await RunAsync(doc.RootElement, ct).ConfigureAwait(false);
    }

    private static byte[] BuildSnmpGet(string community, int[] oidParts)
    {
        var oid = EncodeOid(oidParts);
        var varbind = Seq(Oid(oid), Null());
        var varbindList = Seq(varbind);
        var pdu = Concat(new byte[] { 0xA0 }, Len(Concat(Int(1), Int(0), Int(0), varbindList)));
        var body = Concat(Int(1), Octet(community), pdu); // version SNMPv2c=1
        return Concat(new byte[] { 0x30 }, Len(body));
    }

    private static byte[] Int(int v) => new byte[] { 0x02, 0x01, (byte)v };
    private static byte[] Null() => new byte[] { 0x05, 0x00 };
    private static byte[] Octet(string s)
    {
        var b = System.Text.Encoding.ASCII.GetBytes(s);
        return Concat(new byte[] { 0x04 }, Len(b));
    }
    private static byte[] Oid(byte[] oid) => Concat(new byte[] { 0x06 }, Len(oid));
    private static byte[] Seq(params byte[][] parts)
    {
        var inner = Concat(parts);
        return Concat(new byte[] { 0x30 }, Len(inner));
    }

    private static byte[] EncodeOid(int[] oid)
    {
        var list = new List<byte> { (byte)(40 * oid[0] + oid[1]) };
        for (int i = 2; i < oid.Length; i++)
        {
            int v = oid[i];
            if (v < 128) { list.Add((byte)v); continue; }
            var stack = new Stack<byte>();
            stack.Push((byte)(v & 0x7f));
            v >>= 7;
            while (v > 0) { stack.Push((byte)(0x80 | (v & 0x7f))); v >>= 7; }
            list.AddRange(stack);
        }
        return list.ToArray();
    }

    private static byte[] Len(byte[] content)
    {
        int len = content.Length;
        byte[] l = len < 128 ? new[] { (byte)len } : len < 256 ? new byte[] { 0x81, (byte)len } : new byte[] { 0x82, (byte)(len >> 8), (byte)len };
        return Concat(l, content);
    }

    private static byte[] Concat(params byte[][] parts)
    {
        var n = parts.Sum(p => p.Length);
        var buf = new byte[n];
        int o = 0;
        foreach (var p in parts) { Buffer.BlockCopy(p, 0, buf, o, p.Length); o += p.Length; }
        return buf;
    }

    /// <summary>
    /// Extract SNMP GET response varbind value (after OID), not community / request-id.
    /// </summary>
    private static string? TryExtractSnmpValue(byte[] buf, string? community = null)
    {
        var afterOid = IndexAfterFirstOid(buf);
        if (afterOid < 0) afterOid = 0;
        var num = TryExtractNumberAt(buf, afterOid);
        if (!string.IsNullOrEmpty(num)) return num;
        var text = TryExtractOctetStringAt(buf, afterOid, community);
        if (!string.IsNullOrEmpty(text)) return text;
        // Fallback: last numeric / octet in packet (single-varbind responses).
        return TryExtractNumberAt(buf, 0, preferLast: true)
            ?? TryExtractOctetStringAt(buf, 0, community, preferLast: true);
    }

    private static int IndexAfterFirstOid(byte[] buf)
    {
        for (int i = 0; i < buf.Length - 2; i++)
        {
            if (buf[i] != 0x06) continue; // OBJECT IDENTIFIER
            if (!TryReadAsnLength(buf, i + 1, out var len, out var lenSize)) continue;
            var contentStart = i + 1 + lenSize;
            if (len < 1 || contentStart + len > buf.Length) continue;
            return contentStart + len;
        }
        return -1;
    }

    private static bool TryReadAsnLength(byte[] buf, int idx, out int len, out int size)
    {
        len = 0; size = 0;
        if (idx >= buf.Length) return false;
        var b = buf[idx];
        if (b < 0x80) { len = b; size = 1; return true; }
        var n = b & 0x7f;
        if (n is < 1 or > 3 || idx + 1 + n > buf.Length) return false;
        for (var i = 0; i < n; i++) len = (len << 8) | buf[idx + 1 + i];
        size = 1 + n;
        return true;
    }

    private static string? TryExtractOctetString(byte[] buf) =>
        TryExtractOctetStringAt(buf, 0, null, preferLast: true);

    private static string? TryExtractOctetStringAt(byte[] buf, int start, string? community, bool preferLast = false)
    {
        var found = new List<string>();
        for (int i = Math.Max(0, start); i < buf.Length - 2; i++)
        {
            if (buf[i] != 0x04) continue;
            if (!TryReadAsnLength(buf, i + 1, out var len, out var lenSize)) continue;
            var contentStart = i + 1 + lenSize;
            if (len < 1 || contentStart + len > buf.Length) continue;
            var s = System.Text.Encoding.UTF8.GetString(buf, contentStart, len);
            if (s.Length == 0 || !s.All(ch => !char.IsControl(ch) || ch is '\r' or '\n' or '\t')) continue;
            s = s.Trim();
            if (!string.IsNullOrEmpty(community) && string.Equals(s, community, StringComparison.Ordinal))
                continue;
            found.Add(s);
            if (!preferLast) return s;
        }
        return found.Count > 0 ? found[^1] : null;
    }

    private static string? TryExtractNumber(byte[] buf) => TryExtractNumberAt(buf, 0, preferLast: true);

    private static string? TryExtractNumberAt(byte[] buf, int start, bool preferLast = false)
    {
        string? last = null;
        for (int i = Math.Max(0, start); i < buf.Length - 2; i++)
        {
            // Integer (0x02), Counter32 (0x41), Gauge32 (0x42), TimeTicks (0x43), Counter64 (0x46)
            if (buf[i] is not (0x02 or 0x41 or 0x42 or 0x43 or 0x46)) continue;
            if (!TryReadAsnLength(buf, i + 1, out var len, out var lenSize)) continue;
            var contentStart = i + 1 + lenSize;
            if (len is < 1 or > 8 || contentStart + len > buf.Length) continue;
            long v = 0;
            if (buf[i] == 0x02 && (buf[contentStart] & 0x80) != 0)
            {
                v = -1;
                for (int j = 0; j < len; j++) v = (v << 8) | buf[contentStart + j];
            }
            else
            {
                for (int j = 0; j < len; j++) v = (v << 8) | buf[contentStart + j];
            }
            last = v.ToString();
            if (!preferLast) return last;
        }
        return last;
    }

    // ---- SNMP interface counter polling (ifIn/ifOut trends for Ar-Net parity) ----

    /// <summary>
    /// Polls a device for interface traffic counters (ifInOctets / ifOutOctets).
    /// Returns a list of interface records; called by snmp_poll_interfaces command.
    /// </summary>
    public static async Task<(bool ok, List<Dictionary<string, object?>> interfaces)> PollInterfacesAsync(
        string host, string community, int port, CancellationToken ct)
    {
        var result = new List<Dictionary<string, object?>>();
        try
        {
            using var udp = new UdpClient();
            udp.Connect(host, port);

            // 1. Get ifNumber.0 (1.3.6.1.2.1.2.1.0)
            var ifNumOid = new[] { 1, 3, 6, 1, 2, 1, 2, 1, 0 };
            int ifCount = 0;
            {
                var pkt = BuildSnmpGet(community, ifNumOid);
                await udp.SendAsync(pkt, pkt.Length).ConfigureAwait(false);
                using var cts2 = CancellationTokenSource.CreateLinkedTokenSource(ct);
                cts2.CancelAfter(2000);
                var resp = await udp.ReceiveAsync(cts2.Token).ConfigureAwait(false);
                var n = TryExtractNumber(resp.Buffer);
                if (!int.TryParse(n, out ifCount) || ifCount < 1 || ifCount > 128) ifCount = 0;
            }
            if (ifCount == 0) return (false, result);

            // 2. For each interface: descr, operStatus, speed, HC64 octets (fallback 32-bit), errors
            for (int idx = 1; idx <= ifCount; idx++)
            {
                async Task<long?> GetCounter(int[] oid)
                {
                    try
                    {
                        var pkt = BuildSnmpGet(community, oid);
                        await udp.SendAsync(pkt, pkt.Length).ConfigureAwait(false);
                        using var cts3 = CancellationTokenSource.CreateLinkedTokenSource(ct);
                        cts3.CancelAfter(1500);
                        var resp = await udp.ReceiveAsync(cts3.Token).ConfigureAwait(false);
                        var s = TryExtractNumber(resp.Buffer);
                        return s != null && long.TryParse(s, out var v) ? v : null;
                    }
                    catch { return null; }
                }
                async Task<string?> GetString(int[] oid)
                {
                    try
                    {
                        var pkt = BuildSnmpGet(community, oid);
                        await udp.SendAsync(pkt, pkt.Length).ConfigureAwait(false);
                        using var cts4 = CancellationTokenSource.CreateLinkedTokenSource(ct);
                        cts4.CancelAfter(1500);
                        var resp = await udp.ReceiveAsync(cts4.Token).ConfigureAwait(false);
                        return TryExtractOctetString(resp.Buffer);
                    }
                    catch { return null; }
                }

                var descr   = await GetString(new[] { 1, 3, 6, 1, 2, 1, 2, 2, 1, 2, idx }).ConfigureAwait(false);
                var oper    = await GetCounter(new[] { 1, 3, 6, 1, 2, 1, 2, 2, 1, 8, idx }).ConfigureAwait(false);
                var speed   = await GetCounter(new[] { 1, 3, 6, 1, 2, 1, 2, 2, 1, 5, idx }).ConfigureAwait(false);
                // Prefer ifXTable 64-bit counters when available.
                var inOct   = await GetCounter(new[] { 1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 6, idx }).ConfigureAwait(false)
                              ?? await GetCounter(new[] { 1, 3, 6, 1, 2, 1, 2, 2, 1, 10, idx }).ConfigureAwait(false);
                var outOct  = await GetCounter(new[] { 1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 10, idx }).ConfigureAwait(false)
                              ?? await GetCounter(new[] { 1, 3, 6, 1, 2, 1, 2, 2, 1, 16, idx }).ConfigureAwait(false);
                var inErr   = await GetCounter(new[] { 1, 3, 6, 1, 2, 1, 2, 2, 1, 14, idx }).ConfigureAwait(false);
                var outErr  = await GetCounter(new[] { 1, 3, 6, 1, 2, 1, 2, 2, 1, 20, idx }).ConfigureAwait(false);

                // Keep down/admin ports that answer operStatus even without counters.
                if (inOct == null && outOct == null && oper == null) continue;
                result.Add(new Dictionary<string, object?>
                {
                    ["if_index"]  = idx,
                    ["if_descr"]  = descr ?? "",
                    ["if_speed"]  = speed,
                    ["if_oper_status"] = oper,
                    ["in_octets"] = inOct  ?? 0L,
                    ["out_octets"]= outOct ?? 0L,
                    ["in_errors"] = inErr  ?? 0L,
                    ["out_errors"]= outErr ?? 0L,
                });
            }
            return (result.Count > 0, result);
        }
        catch (Exception ex)
        {
            _ = ex; // log externally
            return (false, result);
        }
    }
}
