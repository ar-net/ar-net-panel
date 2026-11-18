using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Runtime.Versioning;
using System.Xml.Linq;

namespace ArNet.Agent.Telemetry;

/// <summary>
/// Reads Windows Event Log (Security + System/Application Error/Critical).
/// Uses a time watermark (+ max record id) instead of EventBookmark so the
/// agent can be cross-compiled on Linux to win-x64.
/// </summary>
public static class SecurityLogCollector
{
    public static readonly TimeSpan InitialLookback = TimeSpan.FromHours(48);
    private const int MaxPerLog = 2000;
    private static readonly TimeSpan Overlap = TimeSpan.FromMinutes(2);

    private static readonly int[] SecurityIds = { 4624, 4625, 4740, 4672, 4720, 4732, 1102 };

    [SupportedOSPlatform("windows")]
    public static (List<SecurityEventDto> security, List<SystemErrorDto> errors, TelemetryCursors next)
        Collect(TelemetryCursors cursors, ILogger? log = null)
    {
        var security = new List<SecurityEventDto>();
        var errors = new List<SystemErrorDto>();
        var now = DateTimeOffset.UtcNow;
        var since = (cursors.CatchUpFromUtc ?? (cursors.Initialized ? now - TimeSpan.FromMinutes(30) : now - InitialLookback)) - Overlap;
        var next = new TelemetryCursors
        {
            LastPatchScanAt = cursors.LastPatchScanAt,
            CatchUpFromUtc = now,
            Initialized = true,
            SecurityMaxRecordId = cursors.SecurityMaxRecordId,
            SystemMaxRecordId = cursors.SystemMaxRecordId,
            ApplicationMaxRecordId = cursors.ApplicationMaxRecordId,
        };

        try
        {
            var (sec, maxId) = ReadSecurity(since, cursors.SecurityMaxRecordId);
            security.AddRange(sec);
            if (maxId > next.SecurityMaxRecordId) next.SecurityMaxRecordId = maxId;
        }
        catch (Exception ex) { log?.LogWarning(ex, "Odczyt Security Event Log nieudany (uprawnienia / audit policy?)."); }

        try
        {
            var (sys, maxId) = ReadErrors("System", since, cursors.SystemMaxRecordId);
            errors.AddRange(sys);
            if (maxId > next.SystemMaxRecordId) next.SystemMaxRecordId = maxId;
        }
        catch (Exception ex) { log?.LogWarning(ex, "Odczyt System Event Log nieudany."); }

        try
        {
            var (app, maxId) = ReadErrors("Application", since, cursors.ApplicationMaxRecordId);
            errors.AddRange(app);
            if (maxId > next.ApplicationMaxRecordId) next.ApplicationMaxRecordId = maxId;
        }
        catch (Exception ex) { log?.LogWarning(ex, "Odczyt Application Event Log nieudany."); }

        return (security, errors, next);
    }

    /// <summary>Loads events from a JSON file (dev / tests). Shape matches telemetry DTOs.</summary>
    public static (List<SecurityEventDto> security, List<SystemErrorDto> errors) FromSimulatedFile(string path)
    {
        var json = File.ReadAllText(path);
        using var doc = System.Text.Json.JsonDocument.Parse(json);
        var root = doc.RootElement;
        var sec = new List<SecurityEventDto>();
        var err = new List<SystemErrorDto>();
        if (root.TryGetProperty("security_events", out var se) && se.ValueKind == System.Text.Json.JsonValueKind.Array)
        {
            foreach (var e in se.EnumerateArray())
            {
                sec.Add(new SecurityEventDto
                {
                    EventId = e.GetProperty("event_id").GetInt32(),
                    TimeCreated = e.TryGetProperty("time_created", out var t) && t.TryGetDateTimeOffset(out var dto) ? dto : DateTimeOffset.UtcNow,
                    Account = e.TryGetProperty("account", out var a) ? a.GetString() ?? "" : "",
                    SourceIp = e.TryGetProperty("source_ip", out var ip) ? ip.GetString() ?? "" : "",
                    LogonType = e.TryGetProperty("logon_type", out var lt) && lt.ValueKind == System.Text.Json.JsonValueKind.Number ? lt.GetInt32() : null,
                    Severity = e.TryGetProperty("severity", out var s) ? s.GetString() ?? "info" : SeverityFor(e.GetProperty("event_id").GetInt32()),
                });
            }
        }
        return (sec, err);
    }

    private static (List<SecurityEventDto>, long) ReadSecurity(DateTimeOffset since, long afterRecordId)
    {
        var ms = since.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);
        var ids = string.Join(" or ", SecurityIds.Select(id => $"EventID={id}"));
        var xpath = $"*[System[TimeCreated[@SystemTime>='{ms}'] and ({ids})]]";
        var list = new List<SecurityEventDto>();
        long maxId = afterRecordId;
        using var reader = new EventLogReader(new EventLogQuery("Security", PathType.LogName, xpath) { ReverseDirection = false });
        EventRecord? rec;
        while ((rec = reader.ReadEvent()) != null)
        {
            using (rec)
            {
                var rid = rec.RecordId ?? 0;
                if (rid <= afterRecordId) continue;
                if (list.Count >= MaxPerLog) break;
                var parsed = ParseSecurity(rec);
                if (parsed != null)
                {
                    parsed.Raw["record_id"] = rid;
                    list.Add(parsed);
                }
                if (rid > maxId) maxId = rid;
            }
        }
        return (list, maxId);
    }

    private static (List<SystemErrorDto>, long) ReadErrors(string logName, DateTimeOffset since, long afterRecordId)
    {
        var ms = since.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);
        var xpath = $"*[System[TimeCreated[@SystemTime>='{ms}'] and (Level=1 or Level=2)]]";
        var list = new List<SystemErrorDto>();
        long maxId = afterRecordId;
        using var reader = new EventLogReader(new EventLogQuery(logName, PathType.LogName, xpath) { ReverseDirection = false });
        EventRecord? rec;
        while ((rec = reader.ReadEvent()) != null)
        {
            using (rec)
            {
                var rid = rec.RecordId ?? 0;
                if (rid <= afterRecordId) continue;
                if (list.Count >= MaxPerLog) break;
                list.Add(new SystemErrorDto
                {
                    LogName = logName,
                    Provider = rec.ProviderName ?? "",
                    EventId = unchecked((int)(rec.Id & 0xffff)),
                    Level = rec.LevelDisplayName ?? (rec.Level == 1 ? "Critical" : "Error"),
                    Message = Truncate(SafeDescription(rec), 4000),
                    TimeCreated = rec.TimeCreated?.ToUniversalTime() ?? DateTimeOffset.UtcNow,
                });
                if (rid > maxId) maxId = rid;
            }
        }
        return (list, maxId);
    }

    private static SecurityEventDto? ParseSecurity(EventRecord rec)
    {
        var id = unchecked((int)(rec.Id & 0xffff));
        if (!SecurityIds.Contains(id)) return null;
        var fields = NamedData(rec);
        var account = BuildAccount(fields);
        var ip = fields.GetValueOrDefault("IpAddress") ?? fields.GetValueOrDefault("SourceAddress") ?? "";
        if (ip is "-" or "::1" or "127.0.0.1") ip = "";
        int? logonType = null;
        if (fields.TryGetValue("LogonType", out var lt) && int.TryParse(lt, NumberStyles.Integer, CultureInfo.InvariantCulture, out var n))
            logonType = n;

        return new SecurityEventDto
        {
            EventId = id,
            TimeCreated = rec.TimeCreated?.ToUniversalTime() ?? DateTimeOffset.UtcNow,
            Account = Truncate(account, 256),
            SourceIp = Truncate(ip, 64),
            LogonType = logonType,
            Severity = SeverityFor(id),
            Raw = new Dictionary<string, object?>
            {
                ["provider"] = rec.ProviderName,
                ["fields"] = fields.ToDictionary(kv => kv.Key, kv => (object?)kv.Value),
            },
        };
    }

    public static string SeverityFor(int eventId) => eventId switch
    {
        4625 => "medium",
        4740 => "high",
        1102 => "high",
        4720 or 4732 => "medium",
        4672 => "low",
        _ => "info",
    };

    private static string BuildAccount(Dictionary<string, string> fields)
    {
        if (fields.TryGetValue("TargetUserName", out var user) && !string.IsNullOrWhiteSpace(user) && user != "-")
        {
            var dom = fields.GetValueOrDefault("TargetDomainName");
            return !string.IsNullOrWhiteSpace(dom) && dom != "-" ? $"{dom}\\{user}" : user;
        }
        if (fields.TryGetValue("SubjectUserName", out var sub) && !string.IsNullOrWhiteSpace(sub) && sub != "-")
        {
            var dom = fields.GetValueOrDefault("SubjectDomainName");
            return !string.IsNullOrWhiteSpace(dom) && dom != "-" ? $"{dom}\\{sub}" : sub;
        }
        return "";
    }

    private static Dictionary<string, string> NamedData(EventRecord rec)
    {
        var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            var xml = rec.ToXml();
            var doc = XDocument.Parse(xml);
            XNamespace ns = "http://schemas.microsoft.com/win/2004/08/events/event";
            foreach (var data in doc.Descendants(ns + "Data"))
            {
                var name = (string?)data.Attribute("Name");
                if (string.IsNullOrEmpty(name)) continue;
                d[name] = data.Value ?? "";
            }
        }
        catch (Exception) { }
        return d;
    }

    private static string SafeDescription(EventRecord rec)
    {
        try { return rec.FormatDescription() ?? ""; }
        catch (Exception) { return ""; }
    }

    private static string Truncate(string s, int max) => s.Length <= max ? s : s[..max];
}
