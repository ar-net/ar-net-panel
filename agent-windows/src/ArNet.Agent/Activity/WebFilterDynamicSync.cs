using System.Text.Json;
using ArNet.Agent.Api;
using ArNet.Agent.Configuration;

namespace ArNet.Agent.Activity;

/// <summary>
/// Caches dynamic WWW patterns (CERT-scale) under ProgramData and reloads when
/// heartbeat <c>dynamic_revision</c> changes. Static rules stay on the heartbeat path.
/// </summary>
public static class WebFilterDynamicSync
{
    private static readonly object Gate = new();
    private static string _localRevision = "";
    private static DateTimeOffset _lastAttempt = DateTimeOffset.MinValue;
    private static List<BlockRule> _cached = new();

    private static string CachePath =>
        Path.Combine(AgentOptions.DefaultDataDir(), "webfilter-dynamic.json");

    public static string LocalRevision
    {
        get { lock (Gate) return _localRevision; }
    }

    public static IReadOnlyList<BlockRule> CachedRules
    {
        get { lock (Gate) return _cached.ToList(); }
    }

    public static void LoadFromDisk(ILogger log)
    {
        try
        {
            var path = CachePath;
            if (!File.Exists(path)) return;
            var json = File.ReadAllText(path);
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            var rev = root.TryGetProperty("revision", out var r) ? r.GetString() ?? "" : "";
            var rules = new List<BlockRule>();
            if (root.TryGetProperty("patterns", out var arr) && arr.ValueKind == JsonValueKind.Array)
            {
                foreach (var p in arr.EnumerateArray())
                {
                    var kind = p.TryGetProperty("kind", out var k) ? k.GetString() ?? "website" : "website";
                    var pattern = p.TryGetProperty("pattern", out var pat) ? pat.GetString() ?? "" : "";
                    var action = p.TryGetProperty("action", out var act) ? act.GetString() ?? "block" : "block";
                    if (string.IsNullOrWhiteSpace(pattern)) continue;
                    rules.Add(new BlockRule { Kind = kind, Pattern = pattern, Action = action });
                }
            }
            lock (Gate)
            {
                _localRevision = rev;
                _cached = rules;
            }
            log.LogInformation("WebFilterDynamicSync: loaded {Count} patterns (rev {Rev})", rules.Count,
                rev.Length > 12 ? rev[..12] : rev);
        }
        catch (Exception ex)
        {
            log.LogDebug(ex, "WebFilterDynamicSync: disk load skipped");
        }
    }

    /// <summary>
    /// Fetch dynamic snapshot when revision differs. Rate-limited to avoid hammering.
    /// Returns true when matcher should reload dynamic rules.
    /// </summary>
    public static async Task<bool> SyncIfNeededAsync(AgentApiClient client, string? remoteRevision, ILogger log, CancellationToken ct)
    {
        remoteRevision = (remoteRevision ?? "").Trim();
        string local;
        lock (Gate) local = _localRevision;

        if (remoteRevision.Length == 0)
        {
            if (local.Length == 0 && _cached.Count == 0) return false;
            lock (Gate)
            {
                _localRevision = "";
                _cached = new List<BlockRule>();
            }
            try { if (File.Exists(CachePath)) File.Delete(CachePath); } catch { /* ignore */ }
            log.LogInformation("WebFilterDynamicSync: cleared (no active dynamic lists)");
            return true;
        }

        if (string.Equals(local, remoteRevision, StringComparison.Ordinal))
            return false;

        var now = DateTimeOffset.UtcNow;
        if ((now - _lastAttempt).TotalSeconds < 30) return false;
        _lastAttempt = now;

        try
        {
            var snap = await client.GetWebFilterDynamicAsync(local.Length > 0 ? local : null, ct).ConfigureAwait(false);
            if (snap is null)
            {
                // 304 Not Modified — adopt remote revision without rewrite.
                lock (Gate) _localRevision = remoteRevision;
                return false;
            }

            var rules = snap.Patterns
                .Where(p => !string.IsNullOrWhiteSpace(p.Pattern))
                .Select(p => new BlockRule
                {
                    Kind = string.IsNullOrWhiteSpace(p.Kind) ? "website" : p.Kind,
                    Pattern = p.Pattern.Trim(),
                    Action = string.IsNullOrWhiteSpace(p.Action) ? "block" : p.Action,
                })
                .ToList();

            var rev = string.IsNullOrWhiteSpace(snap.Revision) ? remoteRevision : snap.Revision.Trim();
            Directory.CreateDirectory(Path.GetDirectoryName(CachePath)!);
            var payload = JsonSerializer.Serialize(new
            {
                revision = rev,
                patterns = rules.Select(x => new { kind = x.Kind, pattern = x.Pattern, action = x.Action }),
                count = rules.Count,
                saved_at = DateTimeOffset.UtcNow.ToString("o"),
            });
            File.WriteAllText(CachePath, payload);
            lock (Gate)
            {
                _localRevision = rev;
                _cached = rules;
            }
            log.LogInformation("WebFilterDynamicSync: synced {Count} patterns (rev {Rev})", rules.Count,
                rev.Length > 12 ? rev[..12] : rev);
            return true;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            log.LogWarning(ex, "WebFilterDynamicSync: fetch failed");
            return false;
        }
    }
}
