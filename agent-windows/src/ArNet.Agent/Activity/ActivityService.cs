using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using ArNet.Agent.Api;
using ArNet.Agent.Configuration;
using ArNet.Agent.DataGuard;

namespace ArNet.Agent.Activity;

/// <summary>
/// Samples user activity every minute and uploads a batch roughly hourly.
/// Runs from the Windows service session using WTS, Event Log DNS, and NIC counters.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class ActivityService : IDisposable
{
    private readonly ILogger _log;
    private readonly UsbFileAuditor _usbFiles;
    private readonly BlockMatcher _matcher = new();
    private ActivityPolicy _policy = new();
    private bool _dynamicLoaded;
    private DateTimeOffset _nextUpload = DateTimeOffset.UtcNow.AddMinutes(2);
    private DateTimeOffset _lastUpload = DateTimeOffset.MinValue;
    private DateTimeOffset _lastSample = DateTimeOffset.MinValue;
    private DateTimeOffset _lastPrintScan = DateTimeOffset.UtcNow.AddMinutes(-30);
    private DateTimeOffset _lastScreenshot = DateTimeOffset.MinValue;
    private DateTimeOffset _lastEmailScan = DateTimeOffset.MinValue;
    private DateTimeOffset _lastBlockEnforce = DateTimeOffset.MinValue;
    private DateTimeOffset _sessionSlotStart = DateTimeOffset.UtcNow;
    private int _slotActiveSec;
    private int _slotIdleSec;
    private string _account = "";
    private readonly Dictionary<string, (long activeMs, long runningMs, bool elevated, string display)> _apps = new(StringComparer.OrdinalIgnoreCase);
    // Key: account|host  — DNS uses console account; Chromium History uses Users\{name}.
    private readonly Dictionary<string, (string account, int visits, int activeSec, DateTimeOffset last)> _sites = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, (string title, string url)> _siteMeta = new(StringComparer.OrdinalIgnoreCase);
    // Key: account|url
    private readonly Dictionary<string, (string account, string host, string title, int visits, int activeSec, DateTimeOffset last)> _pages = new(StringComparer.OrdinalIgnoreCase);
    private DateTimeOffset _lastBrowserHistory = DateTimeOffset.MinValue;
    private readonly List<ActivityPrintDto> _prints = new();
    private readonly List<ActivityScreenshotDto> _screenshots = new();
    private readonly List<ActivityEmailDto> _emails = new();
    private long _prevBytesInLocal, _prevBytesOutLocal, _prevBytesInInet, _prevBytesOutInet;
    private bool _haveNicBaseline;
    private long _dayInLocal, _dayOutLocal, _dayInInet, _dayOutInet;
    private string _bwDay = "";
    private List<ActivityBandwidthProcessDto>? _bwTop;
    private readonly HashSet<string> _seenDnsKeys = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _seenPrintKeys = new(StringComparer.OrdinalIgnoreCase);
    private Dictionary<int, TimeSpan> _prevCpu = new();
    private string _activeUrl = "";
    private string _activeTitle = "";
    private string _activeHost = "";

    public ActivityService(ILogger log)
    {
        _log = log;
        _usbFiles = new UsbFileAuditor(log);
        WebFilterDynamicSync.LoadFromDisk(log);
        _matcher.LoadDynamic(WebFilterDynamicSync.CachedRules);
        _dynamicLoaded = WebFilterDynamicSync.CachedRules.Count > 0;
    }

    public BlockMatcher Matcher => _matcher;

    public void ApplyPolicy(JsonElement? el)
    {
        if (el is null || el.Value.ValueKind != JsonValueKind.Object) return;
        var p = new ActivityPolicy();
        var o = el.Value;
        if (o.TryGetProperty("work_time", out var w)) p.WorkTime = w.ValueKind == JsonValueKind.True;
        if (o.TryGetProperty("apps", out var a)) p.Apps = a.ValueKind == JsonValueKind.True;
        if (o.TryGetProperty("websites", out var ws)) p.Websites = ws.ValueKind == JsonValueKind.True;
        if (o.TryGetProperty("prints", out var pr)) p.Prints = pr.ValueKind == JsonValueKind.True;
        if (o.TryGetProperty("bandwidth", out var b)) p.Bandwidth = b.ValueKind == JsonValueKind.True;
        if (o.TryGetProperty("screenshots", out var sc)) p.Screenshots = sc.ValueKind == JsonValueKind.True;
        if (o.TryGetProperty("emails", out var em)) p.Emails = em.ValueKind == JsonValueKind.True;
        if (o.TryGetProperty("block_apps", out var ba)) p.BlockApps = ba.ValueKind == JsonValueKind.True;
        if (o.TryGetProperty("block_websites", out var bw)) p.BlockWebsites = bw.ValueKind == JsonValueKind.True;
        if (o.TryGetProperty("tcpip_filter_enabled", out var tcp))
            p.TcpipFilterEnabled = tcp.ValueKind != JsonValueKind.False;
        if (o.TryGetProperty("pac_enabled", out var pac)) p.PacEnabled = pac.ValueKind == JsonValueKind.True;
        if (o.TryGetProperty("mitm_enabled", out var mitm)) p.MitmEnabled = mitm.ValueKind == JsonValueKind.True;
        if (o.TryGetProperty("web_deny_default", out var wdd)) p.WebDenyDefault = wdd.ValueKind == JsonValueKind.True;
        if (o.TryGetProperty("web_allow_list", out var wal) && wal.ValueKind == JsonValueKind.Array)
        {
            foreach (var x in wal.EnumerateArray())
            {
                if (x.ValueKind == JsonValueKind.String)
                {
                    var s = x.GetString();
                    if (!string.IsNullOrWhiteSpace(s)) p.WebAllowList.Add(s.Trim());
                }
            }
        }
        if (o.TryGetProperty("block_page_html", out var bph) && bph.ValueKind == JsonValueKind.String)
            p.BlockPageHtml = bph.GetString() ?? "";
        if (o.TryGetProperty("block_app_message", out var bam) && bam.ValueKind == JsonValueKind.String)
            p.BlockAppMessage = bam.GetString() ?? "";
        if (o.TryGetProperty("block_dataguard_message", out var bdg) && bdg.ValueKind == JsonValueKind.String)
            p.BlockDataGuardMessage = bdg.GetString() ?? "";
        if (o.TryGetProperty("block_file_ext_message", out var bfe) && bfe.ValueKind == JsonValueKind.String)
            p.BlockFileExtMessage = bfe.GetString() ?? "";
        if (o.TryGetProperty("agent_ui", out var ui) && ui.ValueKind == JsonValueKind.Object)
            Tray.TrayHub.ApplyPolicy(ui);
        if (o.TryGetProperty("dynamic_revision", out var drev) && drev.ValueKind == JsonValueKind.String)
            p.DynamicRevision = drev.GetString() ?? "";
        if (o.TryGetProperty("dynamic_enabled", out var den))
            p.DynamicEnabled = den.ValueKind == JsonValueKind.True;
        // Opt-in: UIA reads the interactive desktop (foreground HWND). Default false when omitted.
        if (o.TryGetProperty("uia_active_tab_enabled", out var uia))
            p.UiaActiveTabEnabled = uia.ValueKind == JsonValueKind.True;
        if (o.TryGetProperty("local_networks", out var ln) && ln.ValueKind == JsonValueKind.Array)
        {
            foreach (var x in ln.EnumerateArray())
            {
                var sCidr = x.GetString();
                if (!string.IsNullOrWhiteSpace(sCidr)) p.LocalNetworks.Add(sCidr.Trim());
            }
        }
        if (o.TryGetProperty("idle_break_minutes", out var idle) && idle.TryGetInt32(out var m) && m is >= 1 and <= 120)
            p.IdleBreakMinutes = m;
        if (o.TryGetProperty("screenshot_interval_min", out var si) && si.TryGetInt32(out var sim) && sim is >= 1 and <= 120)
            p.ScreenshotIntervalMin = sim;
        if (o.TryGetProperty("block_rules", out var rules) && rules.ValueKind == JsonValueKind.Array)
        {
            foreach (var r in rules.EnumerateArray())
            {
                var kind = r.TryGetProperty("kind", out var k) ? k.GetString() ?? "" : "";
                var pattern = r.TryGetProperty("pattern", out var pat) ? pat.GetString() ?? "" : "";
                var action = r.TryGetProperty("action", out var act) ? act.GetString() ?? "block" : "block";
                if (string.IsNullOrWhiteSpace(kind) || string.IsNullOrWhiteSpace(pattern)) continue;
                p.BlockRules.Add(new BlockRule { Kind = kind, Pattern = pattern, Action = action });
            }
        }
        var prev = _policy;
        _policy = p;
        _matcher.LoadStatic(p.BlockRules);
        if (!_dynamicLoaded && WebFilterDynamicSync.CachedRules.Count > 0)
        {
            _matcher.LoadDynamic(WebFilterDynamicSync.CachedRules);
            _dynamicLoaded = true;
        }
        // Always re-enforce so turning blocks off clears hosts + stops the local page server.
        var hadWeb = prev.BlockRules.Any(r => string.Equals(r.Kind, "website", StringComparison.OrdinalIgnoreCase));
        var hasWeb = p.BlockRules.Any(r => string.Equals(r.Kind, "website", StringComparison.OrdinalIgnoreCase))
            || p.DynamicEnabled || _matcher.BlockExactCount > 0 || _matcher.BlockSuffixCount > 0;
        if (p.BlockApps || p.BlockWebsites || prev.BlockApps || prev.BlockWebsites || hadWeb || hasWeb
            || prev.TcpipFilterEnabled != p.TcpipFilterEnabled
            || prev.PacEnabled != p.PacEnabled || prev.MitmEnabled != p.MitmEnabled
            || prev.WebDenyDefault != p.WebDenyDefault
            || !prev.WebAllowList.SequenceEqual(p.WebAllowList))
            BlockEnforcer.Enforce(p, _matcher, _log);

        ApplyPacAndProxy(p, prev);
    }

    private void ApplyPacAndProxy(ActivityPolicy p, ActivityPolicy prev)
    {
        var proxyOn = p.PacEnabled || p.MitmEnabled;
        var wasOn = prev.PacEnabled || prev.MitmEnabled;
        if (!OperatingSystem.IsWindows()) return;
        if (!proxyOn && !wasOn
            && p.WebDenyDefault == prev.WebDenyDefault
            && string.Equals(p.BlockPageHtml, prev.BlockPageHtml, StringComparison.Ordinal)
            && p.WebAllowList.SequenceEqual(prev.WebAllowList))
            return;

        var dataDir = AgentOptions.DefaultDataDir();
        try
        {
            MitmProxy.Apply(proxyOn, dataDir, _log);
            LocalHttpProxy.Apply(proxyOn, p.WebDenyDefault, p.WebAllowList, p.BlockPageHtml, _matcher, _log);
        }
        catch (Exception ex)
        {
            _log.LogWarning(ex, "PAC/local HTTP proxy apply failed");
        }
    }

    /// <summary>Sync dynamic CERT lists when heartbeat revision changes; re-enforce on update.</summary>
    public async Task SyncDynamicAsync(AgentApiClient client, CancellationToken ct)
    {
        var rev = _policy.DynamicRevision;
        if (!_policy.DynamicEnabled && string.IsNullOrEmpty(rev) && string.IsNullOrEmpty(WebFilterDynamicSync.LocalRevision))
            return;
        var changed = await WebFilterDynamicSync.SyncIfNeededAsync(client, rev, _log, ct).ConfigureAwait(false);
        if (!changed) return;
        _matcher.LoadDynamic(WebFilterDynamicSync.CachedRules);
        _dynamicLoaded = true;
        BlockEnforcer.Enforce(_policy, _matcher, _log);
    }

    public void Dispose()
    {
        try { BlockTcpFilter.Clear(_log); } catch { /* ignore */ }
        try { LocalHttpProxy.Stop(_log); MitmProxy.Apply(false, AgentOptions.DefaultDataDir(), _log); } catch { /* ignore */ }
        _usbFiles.Dispose();
    }

    public bool Due => DateTimeOffset.UtcNow >= _nextUpload;

    public void ScheduleSoon() => _nextUpload = DateTimeOffset.UtcNow.AddMinutes(1);

    /// <summary>Refreshes cached foreground tab snapshot (heartbeat + activity).</summary>
    public void RefreshActiveTab()
    {
        if (!OperatingSystem.IsWindows() || !_policy.UiaActiveTabEnabled || !_policy.Websites) return;
        MergeUiaSample(UiaActiveTabSampler.TrySample(), DateTimeOffset.UtcNow);
    }

    public (string ActiveUrl, string ActiveTitle) GetActiveTabSnapshot() => (_activeUrl, _activeTitle);

    public async Task TickAndMaybeUploadAsync(AgentApiClient client, CancellationToken ct)
    {
        if (!OperatingSystem.IsWindows()) return;
        SampleOnce();
        var now = DateTimeOffset.UtcNow;
        // Flush pending block violations within ~2 minutes.
        var dueViolations = BlockViolationLog.Pending > 0 && (now - _lastUpload).TotalMinutes >= 2;
        if (!Due && !dueViolations) return;
        try
        {
            await UploadAsync(client, ct);
            _lastUpload = DateTimeOffset.UtcNow;
            _nextUpload = DateTimeOffset.UtcNow.AddHours(1);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _log.LogWarning(ex, "Activity upload failed");
            _nextUpload = DateTimeOffset.UtcNow.AddMinutes(10);
        }
    }

    public async Task ForceCollectAsync(AgentApiClient client, CancellationToken ct)
    {
        SampleOnce();
        await UploadAsync(client, ct);
        _nextUpload = DateTimeOffset.UtcNow.AddHours(1);
    }

    private void SampleOnce()
    {
        var now = DateTimeOffset.UtcNow;
        if (_lastSample != DateTimeOffset.MinValue && (now - _lastSample).TotalSeconds < 45) return;
        var elapsed = _lastSample == DateTimeOffset.MinValue ? 60.0 : Math.Clamp((now - _lastSample).TotalSeconds, 1, 180);
        _lastSample = now;

        var (sessionId, user) = WtsHelper.BestInteractiveUser();
        if (!string.IsNullOrEmpty(user)) _account = user;
        else if (sessionId < 0) _account = ""; // no interactive session — clear stale
        BlockViolationLog.SetHintAccount(_account);

        if (_policy.WorkTime)
            SampleWork(sessionId, elapsed, now);
        // Apps only with a real Windows user — avoids SYSTEM/session noise as "(nieznane)".
        if (_policy.Apps && sessionId >= 0 && !string.IsNullOrWhiteSpace(_account))
            SampleApps(sessionId, elapsed);
        if (_policy.Websites)
        {
            if (_policy.UiaActiveTabEnabled)
                MergeUiaSample(UiaActiveTabSampler.TrySample(), now);
            // DNS Event Log is machine-wide; only attribute when we know who is logged on.
            // Blocked hosts are violations, not "visited websites".
            SampleDns(now);
            if (now - _lastBrowserHistory >= TimeSpan.FromMinutes(5))
            {
                SampleBrowserHistory(now);
                _lastBrowserHistory = now;
            }
        }
        else if (_policy.BlockWebsites || _policy.TcpipFilterEnabled)
        {
            // Still watch DNS for TCP/IP reactive blocks even when WWW accounting is off.
            SampleDnsForBlocks(now);
        }
        if (_policy.Prints && (now - _lastPrintScan).TotalMinutes >= 5)
        {
            SamplePrints(now);
            _lastPrintScan = now;
        }
        if (_policy.Bandwidth)
            SampleBandwidth(now);

        _usbFiles.Tick(_account);
        if (_policy.Screenshots)
        {
            var every = Math.Max(1, _policy.ScreenshotIntervalMin);
            if ((now - _lastScreenshot).TotalMinutes >= every)
            {
                var shot = ScreenshotSampler.TryCapture(_account, _log);
                if (shot != null) _screenshots.Add(shot);
                _lastScreenshot = now;
            }
        }
        if (_policy.Emails && (now - _lastEmailScan).TotalMinutes >= 10)
        {
            _emails.AddRange(EmailHeaderSampler.Sample(_account, _log));
            _lastEmailScan = now;
            if (_emails.Count > 200) _emails.RemoveRange(0, _emails.Count - 150);
        }
        var hasWebsiteRules = _policy.BlockRules.Any(r =>
            string.Equals(r.Kind, "website", StringComparison.OrdinalIgnoreCase)
            && !string.IsNullOrWhiteSpace(r.Pattern))
            || _matcher.BlockExactCount > 0 || _matcher.BlockSuffixCount > 0;
        if ((_policy.BlockApps || _policy.BlockWebsites || hasWebsiteRules) && (now - _lastBlockEnforce).TotalMinutes >= 2)
        {
            BlockEnforcer.Enforce(_policy, _matcher, _log);
            _lastBlockEnforce = now;
        }
    }

    private void MergeUiaSample(UiaActiveTabSampler.Sample? sample, DateTimeOffset now)
    {
        if (sample is null) return;
        _activeTitle = sample.Title;
        _activeUrl = sample.Url;
        _activeHost = sample.Host;
        if (string.IsNullOrWhiteSpace(_activeHost)) return;

        var acct = string.IsNullOrWhiteSpace(_account) ? "" : _account;
        var sk = SiteKey(acct, _activeHost);
        if (!_sites.TryGetValue(sk, out var cur)) cur = (acct, 0, 0, now);
        cur.visits += 1;
        cur.activeSec += 5;
        cur.last = now;
        _sites[sk] = cur;
        _siteMeta.TryGetValue(sk, out var prevMeta);
        _siteMeta[sk] = (
            string.IsNullOrWhiteSpace(_activeTitle) ? prevMeta.title : _activeTitle,
            string.IsNullOrWhiteSpace(_activeUrl) ? prevMeta.url : _activeUrl);

        if (!string.IsNullOrWhiteSpace(_activeUrl))
        {
            var pk = PageKey(acct, _activeUrl);
            if (!_pages.TryGetValue(pk, out var pg)) pg = (acct, _activeHost, _activeTitle, 0, 0, now);
            pg.visits += 1;
            pg.activeSec += 5;
            pg.last = now;
            if (!string.IsNullOrWhiteSpace(_activeTitle)) pg.title = _activeTitle;
            pg.host = _activeHost;
            _pages[pk] = pg;
        }
        CapSites();
    }

    private void SampleDnsForBlocks(DateTimeOffset now)
    {
        foreach (var host in DnsHostsFromEventLog())
        {
            if (string.IsNullOrWhiteSpace(host)) continue;
            var h = host.Trim('.').ToLowerInvariant();
            if (h.Length < 3 || h.Length > 253) continue;
            if (_matcher.IsBlocked(h))
                BlockTcpFilter.ObserveBlockedHost(h, _matcher, _log);
        }
    }

    private void SampleWork(int sessionId, double elapsed, DateTimeOffset now)
    {
        var idleBreak = Math.Max(1, _policy.IdleBreakMinutes) * 60.0;
        var lastInputAge = sessionId >= 0 ? WtsHelper.SecondsSinceLastInput(sessionId) : double.MaxValue;
        var active = sessionId >= 0 && lastInputAge < idleBreak;
        if (active) _slotActiveSec += (int)elapsed;
        else _slotIdleSec += (int)elapsed;

        // Close slot every ~hour of wall clock for upload granularity.
        if ((now - _sessionSlotStart).TotalMinutes >= 55)
            CloseSessionSlot(now);
    }

    private void CloseSessionSlot(DateTimeOffset now)
    {
        if (_slotActiveSec + _slotIdleSec <= 0) { _sessionSlotStart = now; return; }
        // Stored on upload from fields; keep accumulating until upload clears.
        _sessionSlotStart = now;
    }

    private void SampleApps(int sessionId, double elapsedMsBase)
    {
        var elapsedMs = (long)(elapsedMsBase * 1000);
        var cpuNow = new Dictionary<int, TimeSpan>();
        // Prefer non-noise CPU leaders so dwm/csrss/LogonUI do not steal "active" time.
        int topPid = -1;
        double topDelta = 0;
        foreach (var p in Process.GetProcesses())
        {
            try
            {
                if (p.SessionId != sessionId) { p.Dispose(); continue; }
                var name = SafeName(p);
                if (string.IsNullOrEmpty(name)) { p.Dispose(); continue; }
                var noise = IsNoise(name);
                TimeSpan cpu;
                try { cpu = p.TotalProcessorTime; } catch { p.Dispose(); continue; }
                cpuNow[p.Id] = cpu;
                if (!noise && _prevCpu.TryGetValue(p.Id, out var prev))
                {
                    var d = (cpu - prev).TotalMilliseconds;
                    if (d > topDelta) { topDelta = d; topPid = p.Id; }
                }
                if (noise) { p.Dispose(); continue; }
                var key = name;
                if (!_apps.TryGetValue(key, out var cur))
                    cur = (0, 0, false, Trunc(p.ProcessName, 120));
                var elevated = false;
                try { elevated = IsElevated(p); } catch { /* ignore */ }
                cur.runningMs += elapsedMs;
                cur.elevated |= elevated;
                _apps[key] = cur;
                p.Dispose();
            }
            catch { try { p.Dispose(); } catch { /* ignore */ } }
        }
        if (topPid > 0)
        {
            try
            {
                using var top = Process.GetProcessById(topPid);
                if (top.SessionId == sessionId)
                {
                    var key = SafeName(top);
                    if (!string.IsNullOrEmpty(key) && !IsNoise(key) && _apps.TryGetValue(key, out var cur))
                    {
                        cur.activeMs += elapsedMs;
                        _apps[key] = cur;
                    }
                }
            }
            catch { /* process exited */ }
        }
        _prevCpu = cpuNow;
    }

    private static bool IsElevated(Process p)
    {
        try
        {
            // SYSTEM-owned interactive helpers often elevated; best-effort via Handle.
            _ = p.Handle;
            return false;
        }
        catch { return false; }
    }

    private void SampleDns(DateTimeOffset now)
    {
        foreach (var host in DnsHostsFromEventLog())
        {
            if (string.IsNullOrWhiteSpace(host) || host.EndsWith(".local", StringComparison.OrdinalIgnoreCase)) continue;
            if (host.EndsWith(".arpa", StringComparison.OrdinalIgnoreCase)) continue;
            var h = host.Trim('.').ToLowerInvariant();
            if (h.Length < 3 || h.Length > 253) continue;
            if (_matcher.IsBlocked(h))
            {
                // Reactive TCP block + violation log — do NOT inflate "visited websites".
                BlockTcpFilter.ObserveBlockedHost(h, _matcher, _log);
                continue;
            }
            var acct = string.IsNullOrWhiteSpace(_account) ? "" : _account;
            if (acct.Length == 0) continue; // no interactive user → Chromium history owns WWW attribution
            var key = now.ToString("yyyy-MM-dd") + "|" + h;
            if (!_seenDnsKeys.Add(key + "|" + now.Minute)) { /* allow multiple visits */ }
            var sk = SiteKey(acct, h);
            if (!_sites.TryGetValue(sk, out var cur)) cur = (acct, 0, 0, now);
            cur.visits += 1;
            cur.activeSec += 5;
            cur.last = now;
            cur.account = acct;
            _sites[sk] = cur;
        }
        CapSites();
        if (_seenDnsKeys.Count > 5000) _seenDnsKeys.Clear();
    }

    private static string SiteKey(string account, string host) =>
        (account ?? "").Trim() + "|" + (host ?? "").Trim().ToLowerInvariant();

    private static string PageKey(string account, string url) =>
        (account ?? "").Trim() + "|" + (url ?? "").Trim();

    private void SampleBrowserHistory(DateTimeOffset now)
    {
        try
        {
            var browserHits = ChromiumHistorySampler.SampleRecent(TimeSpan.FromHours(6), 150)
                .Concat(FirefoxHistorySampler.SampleRecent(TimeSpan.FromHours(6), 80));
            foreach (var hit in browserHits)
            {
                var h = hit.Host;
                var acct = !string.IsNullOrWhiteSpace(hit.WindowsUser)
                    ? hit.WindowsUser.Trim()
                    : (string.IsNullOrWhiteSpace(_account) ? "" : _account);
                var dedupe = "bh|" + now.ToString("yyyy-MM-dd-HH") + "|" + acct + "|" + h + "|" + hit.Url;
                if (!_seenDnsKeys.Add(dedupe)) continue;
                var sk = SiteKey(acct, h);
                if (!_sites.TryGetValue(sk, out var cur)) cur = (acct, 0, 0, hit.LastSeen);
                cur.visits += Math.Max(1, Math.Min(hit.Visits, 5));
                var dwell = hit.ActiveSeconds > 0
                    ? Math.Min(hit.ActiveSeconds, 8 * 3600)
                    : Math.Max(15, Math.Min(hit.Visits * 20, 300));
                cur.activeSec += dwell;
                if (hit.LastSeen > cur.last) cur.last = hit.LastSeen;
                cur.account = acct;
                _sites[sk] = cur;
                if (!string.IsNullOrWhiteSpace(hit.Title) || !string.IsNullOrWhiteSpace(hit.Url))
                    _siteMeta[sk] = (hit.Title, hit.Url);
                if (!string.IsNullOrWhiteSpace(hit.Url))
                {
                    var uk = PageKey(acct, hit.Url);
                    if (!_pages.TryGetValue(uk, out var pg))
                        pg = (acct, h, hit.Title, 0, 0, hit.LastSeen);
                    pg.visits += Math.Max(1, Math.Min(hit.Visits, 5));
                    pg.activeSec += dwell;
                    if (hit.LastSeen > pg.last) pg.last = hit.LastSeen;
                    if (!string.IsNullOrWhiteSpace(hit.Title)) pg.title = hit.Title;
                    pg.host = h;
                    pg.account = acct;
                    _pages[uk] = pg;
                }
            }
            CapSites();
            CapPages();
        }
        catch (Exception ex)
        {
            _log.LogDebug(ex, "browser history sample failed");
        }
    }

    private void CapSites()
    {
        if (_sites.Count <= 2000) return;
        foreach (var old in _sites.OrderBy(kv => kv.Value.last).Take(_sites.Count - 1500).Select(kv => kv.Key).ToList())
        {
            _sites.Remove(old);
            _siteMeta.Remove(old);
        }
    }

    private void CapPages()
    {
        if (_pages.Count <= 800) return;
        foreach (var old in _pages.OrderBy(kv => kv.Value.last).Take(_pages.Count - 600).Select(kv => kv.Key).ToList())
            _pages.Remove(old);
    }

    private static IEnumerable<string> DnsHostsFromEventLog()
    {
        var hosts = new List<string>();
        try
        {
            var query = new System.Diagnostics.Eventing.Reader.EventLogQuery(
                "Microsoft-Windows-DNS-Client/Operational",
                System.Diagnostics.Eventing.Reader.PathType.LogName,
                "*[System[(EventID=3008 or EventID=3018 or EventID=3020)]]")
            { ReverseDirection = true };
            using var reader = new System.Diagnostics.Eventing.Reader.EventLogReader(query);
            for (var i = 0; i < 80; i++)
            {
                using var rec = reader.ReadEvent();
                if (rec is null) break;
                var msg = rec.FormatDescription() ?? "";
                foreach (var h in ExtractDnsHosts(msg))
                    hosts.Add(h);
            }
        }
        catch
        {
            // Event log may be disabled — fall through to displaydns.
        }

        // Always merge displaydns when EventLog returned nothing (common on PL Windows / disabled Operational log).
        if (hosts.Count == 0)
        {
            try
            {
                var psi = new ProcessStartInfo("ipconfig", "/displaydns")
                {
                    RedirectStandardOutput = true, UseShellExecute = false, CreateNoWindow = true,
                    StandardOutputEncoding = Encoding.GetEncoding(0)
                };
                using var p = Process.Start(psi);
                if (p is not null)
                {
                    var output = p.StandardOutput.ReadToEnd();
                    p.WaitForExit(8000);
                    // EN: "Record Name", PL: "Nazwa rekordu" (+ dotted leaders)
                    foreach (Match m in Regex.Matches(output,
                                 @"(?:Record Name|Nazwa rekordu)[\s\.]*:\s*(\S+)",
                                 RegexOptions.IgnoreCase | RegexOptions.CultureInvariant))
                        hosts.Add(m.Groups[1].Value);
                    // Language-agnostic fallback: any FQDN-looking token after a colon on its own line.
                    if (hosts.Count == 0)
                    {
                        foreach (var h in ExtractDnsHosts(output))
                            hosts.Add(h);
                    }
                }
            }
            catch { /* ignore */ }
        }
        return hosts.Distinct(StringComparer.OrdinalIgnoreCase);
    }

    private static IEnumerable<string> ExtractDnsHosts(string text)
    {
        if (string.IsNullOrEmpty(text)) yield break;
        foreach (Match m in Regex.Matches(text,
                     @"\b([a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)+)\b"))
        {
            var h = m.Groups[1].Value;
            if (h.Contains('.', StringComparison.Ordinal) && !h.EndsWith(".arpa", StringComparison.OrdinalIgnoreCase))
                yield return h;
        }
    }

    private void SamplePrints(DateTimeOffset now)
    {
        try
        {
            var query = new System.Diagnostics.Eventing.Reader.EventLogQuery(
                "Microsoft-Windows-PrintService/Operational",
                System.Diagnostics.Eventing.Reader.PathType.LogName,
                "*[System[(EventID=307)]]")
            { ReverseDirection = true };
            using var reader = new System.Diagnostics.Eventing.Reader.EventLogReader(query);
            for (var i = 0; i < 40; i++)
            {
                using var rec = reader.ReadEvent();
                if (rec is null) break;
                if (rec.TimeCreated is { } tc && tc < now.AddHours(-6)) break;
                var key = (rec.RecordId ?? 0L).ToString();
                if (!_seenPrintKeys.Add(key)) continue;
                var msg = rec.FormatDescription() ?? "";
                var doc = Trunc(Regex.Match(msg, @"Document(?: owned by|,)\s*([^,\r\n]+)", RegexOptions.IgnoreCase).Groups[1].Value, 200);
                var printer = Trunc(Regex.Match(msg, @"on\s+(.+?)\s+owned", RegexOptions.IgnoreCase).Groups[1].Value, 120);
                if (string.IsNullOrEmpty(printer))
                    printer = Trunc(Regex.Match(msg, @"printer\s+(.+?)[\.\r\n]", RegexOptions.IgnoreCase).Groups[1].Value, 120);
                var pages = 1;
                var pm = Regex.Match(msg, @"(\d+)\s+pages?", RegexOptions.IgnoreCase);
                if (pm.Success && int.TryParse(pm.Groups[1].Value, out var pg)) pages = pg;
                _prints.Add(new ActivityPrintDto
                {
                    ObservedAt = (rec.TimeCreated ?? now).ToUniversalTime().ToString("o"),
                    Printer = string.IsNullOrEmpty(printer) ? "unknown" : printer.Trim(),
                    DocumentName = string.IsNullOrEmpty(doc) ? "" : doc.Trim(),
                    Pages = pages,
                    JobStatus = "printed",
                });
            }
        }
        catch (Exception ex)
        {
            _log.LogDebug(ex, "Print event scan skipped");
        }
        if (_prints.Count > 500) _prints.RemoveRange(0, _prints.Count - 400);
        if (_seenPrintKeys.Count > 2000) _seenPrintKeys.Clear();
    }

    private void SampleBandwidth(DateTimeOffset now)
    {
        long binLocal = 0, boutLocal = 0, binInet = 0, boutInet = 0;
        long binAll = 0, boutAll = 0;
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up) continue;
                if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel) continue;
                var s = nic.GetIPStatistics();
                var recv = s.BytesReceived;
                var sent = s.BytesSent;
                binAll += recv;
                boutAll += sent;
                if (NicLooksLan(nic))
                {
                    binLocal += recv;
                    boutLocal += sent;
                }
                else
                {
                    binInet += recv;
                    boutInet += sent;
                }
            }
        }
        catch { return; }

        // Prefer TCP remote classification when enough established peers exist.
        double? tcpLanShare = null;
        try { if (OperatingSystem.IsWindows()) tcpLanShare = TcpTableSampler.LanShare(); } catch { /* ignore */ }
        if (tcpLanShare is { } share)
        {
            binLocal = (long)(binAll * share);
            boutLocal = (long)(boutAll * share);
            binInet = binAll - binLocal;
            boutInet = boutAll - boutLocal;
        }
        try
        {
            if (OperatingSystem.IsWindows())
            {
                var tops = TcpTableSampler.TopByPid(10);
                var totalConn = tops.Sum(t => t.Lan + t.Internet);
                if (totalConn > 0 && binAll + boutAll > 0)
                {
                    _bwTop = tops.Select(t =>
                    {
                        var w = (double)(t.Lan + t.Internet) / totalConn;
                        var lanW = totalConn > 0 ? (double)t.Lan / totalConn : 0;
                        var inetW = totalConn > 0 ? (double)t.Internet / totalConn : 0;
                        return new ActivityBandwidthProcessDto
                        {
                            Pid = t.Pid,
                            Name = t.Name,
                            BytesInLocal = (long)(_dayInLocal * lanW),
                            BytesOutLocal = (long)(_dayOutLocal * lanW),
                            BytesInInternet = (long)(_dayInInet * inetW),
                            BytesOutInternet = (long)(_dayOutInet * inetW),
                        };
                    }).ToList();
                }
            }
        }
        catch { /* ignore */ }

        var day = now.UtcDateTime.ToString("yyyy-MM-dd");
        if (_bwDay != day)
        {
            _bwDay = day;
            _dayInLocal = _dayOutLocal = _dayInInet = _dayOutInet = 0;
            _prevBytesInLocal = _prevBytesOutLocal = _prevBytesInInet = _prevBytesOutInet = 0;
            _haveNicBaseline = false;
        }
        if (!_haveNicBaseline)
        {
            _prevBytesInLocal = binLocal; _prevBytesOutLocal = boutLocal;
            _prevBytesInInet = binInet; _prevBytesOutInet = boutInet;
            _haveNicBaseline = true;
            return;
        }
        _dayInLocal += Math.Max(0, binLocal - _prevBytesInLocal);
        _dayOutLocal += Math.Max(0, boutLocal - _prevBytesOutLocal);
        _dayInInet += Math.Max(0, binInet - _prevBytesInInet);
        _dayOutInet += Math.Max(0, boutInet - _prevBytesOutInet);
        _prevBytesInLocal = binLocal; _prevBytesOutLocal = boutLocal;
        _prevBytesInInet = binInet; _prevBytesOutInet = boutInet;
    }

    /// <summary>LAN heuristic: NIC has only private IPv4 (RFC1918/link-local) and no public IPv4.</summary>
    private static bool NicLooksLan(NetworkInterface nic)
    {
        var hasPrivate = false;
        var hasPublic = false;
        foreach (var ua in nic.GetIPProperties().UnicastAddresses)
        {
            if (ua.Address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) continue;
            var b = ua.Address.GetAddressBytes();
            if (b.Length != 4) continue;
            if (IsPrivateIpv4(b)) hasPrivate = true;
            else if (b[0] != 169 || b[1] != 254) hasPublic = true; // skip APIPA as public
        }
        if (hasPublic) return false;
        if (hasPrivate) return true;
        // No IPv4: treat Wi‑Fi/WWAN as internet, Ethernet/unknown as LAN.
        return nic.NetworkInterfaceType is NetworkInterfaceType.Ethernet
            or NetworkInterfaceType.GigabitEthernet
            or NetworkInterfaceType.FastEthernetT
            or NetworkInterfaceType.FastEthernetFx;
    }

    private static bool IsPrivateIpv4(byte[] b) =>
        b[0] == 10
        || (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
        || (b[0] == 192 && b[1] == 168);

    private async Task UploadAsync(AgentApiClient client, CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        var day = now.UtcDateTime.ToString("yyyy-MM-dd");
        var batch = new ActivityBatch
        {
            Account = _account,
            CollectedAt = now.ToString("o"),
            ActiveUrl = Trunc(_activeUrl, 2000),
            ActiveTitle = Trunc(_activeTitle, 500),
        };

        if (_policy.WorkTime && (_slotActiveSec > 0 || _slotIdleSec > 0))
        {
            batch.Sessions.Add(new ActivitySessionDto
            {
                StartedAt = _sessionSlotStart.ToString("o"),
                EndedAt = now.ToString("o"),
                ActiveSeconds = _slotActiveSec,
                IdleSeconds = _slotIdleSec,
            });
        }
        if (_policy.Apps && !string.IsNullOrWhiteSpace(_account))
        {
            foreach (var (exe, v) in _apps)
            {
                batch.Apps.Add(new ActivityAppDto
                {
                    Day = day, Account = Trunc(_account, 120),
                    ExeName = Trunc(exe, 180), DisplayName = Trunc(v.display, 180),
                    ActiveMs = v.activeMs, RunningMs = v.runningMs, Elevated = v.elevated,
                });
            }
        }
        if (_policy.Websites)
        {
            foreach (var (sk, v) in _sites)
            {
                var acct = Trunc(string.IsNullOrWhiteSpace(v.account) ? _account : v.account, 120);
                if (string.IsNullOrWhiteSpace(acct)) continue; // never upload unattributed WWW
                _siteMeta.TryGetValue(sk, out var meta);
                var host = sk.Contains('|') ? sk[(sk.IndexOf('|') + 1)..] : sk;
                if (_matcher.IsBlocked(host)) continue;
                var isActiveHost = !string.IsNullOrWhiteSpace(_activeHost)
                    && string.Equals(host, _activeHost, StringComparison.OrdinalIgnoreCase);
                batch.Websites.Add(new ActivityWebsiteDto
                {
                    Day = day,
                    Account = acct,
                    Host = Trunc(host, 253), Visits = v.visits,
                    ActiveSeconds = v.activeSec, LastSeenAt = v.last.ToString("o"),
                    LastTitle = Trunc(meta.title ?? "", 180),
                    LastUrl = Trunc(meta.url ?? "", 500),
                    ActiveTitle = isActiveHost ? Trunc(_activeTitle, 500) : "",
                    ActiveUrl = isActiveHost ? Trunc(_activeUrl, 2000) : "",
                });
            }
            foreach (var (uk, v) in _pages)
            {
                var acct = Trunc(string.IsNullOrWhiteSpace(v.account) ? _account : v.account, 120);
                if (string.IsNullOrWhiteSpace(acct)) continue;
                var url = uk.Contains('|') ? uk[(uk.IndexOf('|') + 1)..] : uk;
                if (_matcher.IsBlocked(v.host)) continue;
                var isActivePage = !string.IsNullOrWhiteSpace(_activeUrl)
                    && string.Equals(url, _activeUrl, StringComparison.OrdinalIgnoreCase);
                batch.WebsitePages.Add(new ActivityWebsitePageDto
                {
                    Day = day,
                    Account = acct,
                    Host = Trunc(v.host, 253), Url = Trunc(url, 500),
                    Title = Trunc(v.title ?? "", 180), Visits = v.visits,
                    ActiveSeconds = v.activeSec, LastSeenAt = v.last.ToString("o"),
                    ActiveTitle = isActivePage ? Trunc(_activeTitle, 500) : "",
                    ActiveUrl = isActivePage ? Trunc(_activeUrl, 2000) : "",
                });
            }
        }
        if (_policy.Prints) batch.Prints.AddRange(_prints);
        if (_policy.Bandwidth)
        {
            batch.Bandwidth = new ActivityBandwidthDto
            {
                Day = string.IsNullOrEmpty(_bwDay) ? day : _bwDay,
                BytesInLocal = _dayInLocal, BytesOutLocal = _dayOutLocal,
                BytesInInternet = _dayInInet, BytesOutInternet = _dayOutInet,
                TopProcesses = _bwTop,
            };
        }
        if (_policy.Screenshots) batch.Screenshots.AddRange(_screenshots);
        if (_policy.Emails) batch.Emails.AddRange(_emails);
        batch.UsbFiles.AddRange(_usbFiles.Drain());
        batch.BlockViolations.AddRange(BlockViolationLog.Drain());

        if (batch.Sessions.Count == 0 && batch.Apps.Count == 0 && batch.Websites.Count == 0
            && batch.WebsitePages.Count == 0
            && batch.Prints.Count == 0 && batch.Bandwidth is null
            && batch.Screenshots.Count == 0 && batch.Emails.Count == 0 && batch.UsbFiles.Count == 0
            && batch.BlockViolations.Count == 0)
        {
            _log.LogDebug("Activity batch empty — skip upload");
            return;
        }

        await client.ActivityAsync(batch, ct);
        _log.LogInformation("Activity uploaded: sessions={S} apps={A} sites={W} pages={Pg} prints={P} shots={Sc} mail={E} usb={U} violations={V}",
            batch.Sessions.Count, batch.Apps.Count, batch.Websites.Count, batch.WebsitePages.Count, batch.Prints.Count,
            batch.Screenshots.Count, batch.Emails.Count, batch.UsbFiles.Count, batch.BlockViolations.Count);

        _slotActiveSec = 0; _slotIdleSec = 0; _sessionSlotStart = now;
        _apps.Clear(); _sites.Clear(); _siteMeta.Clear(); _pages.Clear(); _prints.Clear();
        _screenshots.Clear(); _emails.Clear();
        _dayInLocal = _dayOutLocal = _dayInInet = _dayOutInet = 0;
    }

    private static string SafeName(Process p)
    {
        try { return Path.GetFileName(p.MainModule?.FileName ?? p.ProcessName + ".exe"); }
        catch { return p.ProcessName + ".exe"; }
    }

    private static readonly HashSet<string> NoiseExes = new(StringComparer.OrdinalIgnoreCase)
    {
        "Idle", "System", "Registry", "smss.exe", "csrss.exe", "wininit.exe", "services.exe",
        "lsass.exe", "svchost.exe", "fontdrvhost.exe", "dwm.exe", "winlogon.exe", "LogonUI.exe",
        "userinit.exe", "sihost.exe", "taskhostw.exe", "taskhost.exe", "RuntimeBroker.exe",
        "ApplicationFrameHost.exe", "ShellExperienceHost.exe", "StartMenuExperienceHost.exe",
        "SearchApp.exe", "SearchHost.exe", "SearchUI.exe", "TextInputHost.exe", "ctfmon.exe",
        "conhost.exe", "dllhost.exe", "rundll32.exe", "backgroundTaskHost.exe", "smartscreen.exe",
        "SecurityHealthService.exe", "SecurityHealthSystray.exe", "MsMpEng.exe", "NisSrv.exe",
        "Widgets.exe", "WidgetService.exe", "LockApp.exe", "SystemSettings.exe",
        "SystemSettingsBroker.exe", "CrossDeviceService.exe", "PhoneExperienceHost.exe",
        "GameBar.exe", "GameBarFTServer.exe", "audiodg.exe", "spoolsv.exe", "WUDFHost.exe",
        "ArNetAgent.exe", "ArNetAgentTray.exe", "ArNetRemoteHelper.exe", "ArNetScanServer.exe",
        "nVisionA_Session.exe", "nVision.exe", "Memory Compression", "Secure System",
        "Identity_Helper.exe", "CrashHelper.exe", "StoreDesktopExtension.exe",
        "vm3dservice.exe", "vmtoolsd.exe", "VGAuthService.exe", "vmacthlp.exe",
        "NVDisplay.Container.exe", "nvidia-smi.exe", "dwm.exe", "fontdrvhost.exe",
    };

    private static bool IsNoise(string name)
    {
        if (string.IsNullOrWhiteSpace(name)) return true;
        var n = Path.GetFileName(name.Trim());
        if (NoiseExes.Contains(n)) return true;
        if (n.StartsWith("svchost", StringComparison.OrdinalIgnoreCase)) return true;
        if (n.StartsWith("Windows.", StringComparison.OrdinalIgnoreCase)) return true;
        if (n.StartsWith("Microsoft.Windows.", StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }

    private static string Trunc(string s, int n)
    {
        s = (s ?? "").Trim();
        return s.Length <= n ? s : s[..n];
    }
}

[SupportedOSPlatform("windows")]
internal static class WtsHelper
{
    public static (int sessionId, string user) ActiveConsoleUser() => BestInteractiveUser();

    /// <summary>
    /// Prefer console session with a username; else any Active/Connected interactive RDP/console
    /// session (MAPY/STRAŻ often have the user on RDP while console is empty).
    /// </summary>
    public static (int sessionId, string user) BestInteractiveUser()
    {
        var consoleSid = WTSGetActiveConsoleSessionId();
        if (consoleSid != 0xFFFFFFFF && TryQueryAccount(consoleSid, out var consoleUser) && consoleUser.Length > 0)
            return ((int)consoleSid, consoleUser);

        var bestSid = -1;
        var bestUser = "";
        var bestRank = -1;
        foreach (var (sid, state) in EnumerateSessions())
        {
            if (sid == 0) continue; // services
            if (!TryQueryAccount((uint)sid, out var user) || user.Length == 0) continue;
            // WTSActive=0, WTSConnected=1, WTSDisconnected=4 — prefer active, then connected, then disconnected.
            var rank = state switch
            {
                0 => 300, // Active
                1 => 200, // Connected
                4 => 100, // Disconnected (still a real user)
                _ => 10,
            };
            if (consoleSid != 0xFFFFFFFF && sid == (int)consoleSid) rank += 50;
            if (rank > bestRank)
            {
                bestRank = rank;
                bestSid = sid;
                bestUser = user;
            }
        }
        if (bestSid >= 0 && bestUser.Length > 0)
            return (bestSid, bestUser);

        if (consoleSid != 0xFFFFFFFF)
            return ((int)consoleSid, "");
        return (-1, "");
    }

    private static List<(int SessionId, int State)> EnumerateSessions()
    {
        var list = new List<(int, int)>();
        if (!WTSEnumerateSessionsW(IntPtr.Zero, 0, 1, out var ptr, out var count) || ptr == IntPtr.Zero || count <= 0)
            return list;
        try
        {
            var stride = Marshal.SizeOf<WTS_SESSION_INFO>();
            for (var i = 0; i < count; i++)
            {
                var info = Marshal.PtrToStructure<WTS_SESSION_INFO>(ptr + i * stride);
                list.Add((info.SessionId, info.State));
            }
        }
        finally { WTSFreeMemory(ptr); }
        return list;
    }

    public static double SecondsSinceLastInput(int sessionId)
    {
        if (!WTSQuerySessionInformation(IntPtr.Zero, sessionId, WTS_INFO_CLASS.WTSSessionInfo, out var ptr, out _))
            return double.MaxValue;
        try
        {
            var info = Marshal.PtrToStructure<WTSINFO>(ptr);
            // LastInputTime is FILETIME-like large integer (UTC 100ns since 1601) on some builds; treat 0 as unknown.
            if (info.LastInputTime == 0) return 0;
            var dt = DateTime.FromFileTimeUtc(info.LastInputTime);
            return Math.Max(0, (DateTime.UtcNow - dt).TotalSeconds);
        }
        catch { return 0; }
        finally { WTSFreeMemory(ptr); }
    }

    /// <summary>Returns DOMAIN\user (or bare user). Must use WTSQuerySessionInformationW + PtrToStringUni.</summary>
    private static bool TryQueryAccount(uint sessionId, out string account)
    {
        account = "";
        if (!QueryWtsString((int)sessionId, WTS_INFO_CLASS.WTSUserName, out var user) || string.IsNullOrWhiteSpace(user))
            return false;
        user = SanitizeAccountToken(user);
        if (user.Length == 0) return false;

        var domain = "";
        if (QueryWtsString((int)sessionId, WTS_INFO_CLASS.WTSDomainName, out var dom))
            domain = SanitizeAccountToken(dom);

        account = domain.Length > 0 && !domain.Equals(user, StringComparison.OrdinalIgnoreCase)
            ? domain + "\\" + user
            : user;
        return account.Length > 0;
    }

    private static bool QueryWtsString(int sessionId, WTS_INFO_CLASS kind, out string value)
    {
        value = "";
        // ExactSpelling + W entrypoint: CharSet.Unicode alone can still bind the ANSI "A" export
        // on some runtimes; PtrToStringUni on an ANSI buffer → CJK mojibake (StraZ → 瑓慲z).
        if (!WTSQuerySessionInformationW(IntPtr.Zero, sessionId, kind, out var ptr, out var bytes) || ptr == IntPtr.Zero)
            return false;
        try
        {
            value = Marshal.PtrToStringUni(ptr)?.Trim() ?? "";
            // bytes includes trailing NUL wchar (2); if buffer looks like ANSI (odd/short), reject.
            if (bytes > 0 && bytes < 4 && value.Length > 0)
            {
                /* keep; single-char names are valid */
            }
            value = SanitizeAccountToken(value);
            return value.Length > 0;
        }
        finally { WTSFreeMemory(ptr); }
    }

    private static string SanitizeAccountToken(string s)
    {
        if (string.IsNullOrWhiteSpace(s)) return "";
        s = s.Trim().Trim('\0');
        if (LooksLikeUtf16Mojibake(s))
        {
            var repaired = TryRepairUtf8AsUtf16(s);
            s = repaired;
            if (string.IsNullOrWhiteSpace(s)) return "";
        }
        // Any CJK in a Windows SAM/domain token = encoding bug; never upload.
        foreach (var ch in s)
        {
            if (ch < 32 && ch != '\t') return "";
            if (ch >= 0x3400 && ch <= 0x9FFF) return "";
        }
        return s.Length <= 120 ? s : s[..120];
    }

    private static bool LooksLikeUtf16Mojibake(string s)
    {
        var cjk = 0;
        foreach (var ch in s)
            if (ch >= 0x3400 && ch <= 0x9FFF) cjk++;
        return cjk > 0 && cjk * 2 >= s.Length;
    }

    /// <summary>Recover ASCII/UTF-8 when UTF-8 bytes were wrongly read as UTF-16LE (StraZ→瑓慲z).</summary>
    private static string TryRepairUtf8AsUtf16(string s)
    {
        try
        {
            var bytes = new byte[s.Length * 2];
            for (var i = 0; i < s.Length; i++)
            {
                var u = (ushort)s[i];
                bytes[i * 2] = (byte)(u & 0xff);
                bytes[i * 2 + 1] = (byte)(u >> 8);
            }
            var len = bytes.Length;
            while (len > 0 && bytes[len - 1] == 0) len--;
            var recovered = System.Text.Encoding.UTF8.GetString(bytes, 0, len).Trim().Trim('\0');
            if (recovered.Length == 0 || LooksLikeUtf16Mojibake(recovered)) return "";
            foreach (var ch in recovered)
            {
                var ok = (ch is >= 'A' and <= 'Z') || (ch is >= 'a' and <= 'z') || (ch is >= '0' and <= '9') ||
                         ch is '.' or '_' or '-' or '+' or '\\' or '@';
                if (!ok) return "";
            }
            return recovered.Length <= 120 ? recovered : recovered[..120];
        }
        catch { return ""; }
    }

    private enum WTS_INFO_CLASS
    {
        WTSUserName = 5,
        WTSDomainName = 7,
        WTSSessionInfo = 24,
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WTS_SESSION_INFO
    {
        public int SessionId;
        public IntPtr pWinStationName;
        public int State;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WTSINFO
    {
        public int State;
        public int SessionId;
        public int IncomingBytes;
        public int OutgoingBytes;
        public int IncomingFrames;
        public int OutgoingFrames;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string WinStationName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 17)] public string Domain;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 21)] public string UserName;
        public long ConnectTime;
        public long DisconnectTime;
        public long LastInputTime;
        public long LogonTime;
        public long CurrentTime;
    }

    [DllImport("kernel32.dll")] private static extern uint WTSGetActiveConsoleSessionId();
    [DllImport("wtsapi32.dll", EntryPoint = "WTSEnumerateSessionsW", ExactSpelling = true, SetLastError = true)]
    private static extern bool WTSEnumerateSessionsW(IntPtr hServer, int reserved, int version, out IntPtr ppSessionInfo, out int pCount);
    [DllImport("wtsapi32.dll", EntryPoint = "WTSQuerySessionInformationW", ExactSpelling = true, SetLastError = true)]
    private static extern bool WTSQuerySessionInformationW(IntPtr hServer, int sessionId, WTS_INFO_CLASS wtsInfoClass, out IntPtr ppBuffer, out int pBytesReturned);
    // Keep WTSINFO path on the W entrypoint too (LastInputTime).
    [DllImport("wtsapi32.dll", EntryPoint = "WTSQuerySessionInformationW", ExactSpelling = true, SetLastError = true)]
    private static extern bool WTSQuerySessionInformation(IntPtr hServer, int sessionId, WTS_INFO_CLASS wtsInfoClass, out IntPtr ppBuffer, out int pBytesReturned);
    [DllImport("wtsapi32.dll")] private static extern void WTSFreeMemory(IntPtr pMemory);
}
