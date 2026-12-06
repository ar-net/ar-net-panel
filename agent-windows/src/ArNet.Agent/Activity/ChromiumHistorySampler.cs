using System.Data;
using Microsoft.Data.Sqlite;

namespace ArNet.Agent.Activity;

/// <summary>
/// Reads recent Chromium-family History (copy-on-read) for host + title + URL + visit_duration.
/// </summary>
internal static class ChromiumHistorySampler
{
    // Chrome/WebKit epoch: microseconds since 1601-01-01 UTC.
    private static readonly DateTime WebkitEpoch = new(1601, 1, 1, 0, 0, 0, DateTimeKind.Utc);

    /// <param name="ActiveSeconds">Sum of Chromium <c>visits.visit_duration</c> (seconds); 0 = unknown.</param>
    public sealed record Hit(string Host, string Title, string Url, int Visits, DateTimeOffset LastSeen, string WindowsUser, int ActiveSeconds = 0);

    public static IReadOnlyList<Hit> SampleRecent(TimeSpan lookback, int limit = 120)
    {
        var hits = new List<Hit>();
        if (!OperatingSystem.IsWindows()) return hits;

        var sinceWebkit = (long)(DateTime.UtcNow.Subtract(lookback) - WebkitEpoch).TotalMicroseconds;
        foreach (var (db, windowsUser) in DiscoverHistoryDbs().Take(12))
        {
            try
            {
                foreach (var h in QueryDb(db, windowsUser, sinceWebkit, Math.Max(20, limit / 2)))
                {
                    hits.Add(h);
                    if (hits.Count >= limit) return hits;
                }
            }
            catch
            {
                /* locked / corrupt / profile in use */
            }
        }
        return hits;
    }

    /// <summary>Yields History DB paths with the Windows profile folder name (Users\{name}).</summary>
    private static IEnumerable<(string Path, string WindowsUser)> DiscoverHistoryDbs()
    {
        var roots = new List<(string Root, string User)>();
        try
        {
            var users = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Users");
            if (Directory.Exists(users))
            {
                var machine = Environment.MachineName ?? "";
                foreach (var userDir in Directory.EnumerateDirectories(users))
                {
                    var name = Path.GetFileName(userDir);
                    if (name is "Public" or "Default" or "Default User" or "All Users") continue;
                    // Prefer MACHINE\sam so UI matches local WTS accounts; domain SAM still matches via accountKey.
                    if (string.IsNullOrWhiteSpace(name)) continue;
                    var winUser = string.IsNullOrWhiteSpace(machine) ? name : machine + "\\" + name;
                    roots.Add((Path.Combine(userDir, @"AppData\Local\Google\Chrome\User Data"), winUser));
                    roots.Add((Path.Combine(userDir, @"AppData\Local\Google\Chrome Beta\User Data"), winUser));
                    roots.Add((Path.Combine(userDir, @"AppData\Local\Microsoft\Edge\User Data"), winUser));
                    roots.Add((Path.Combine(userDir, @"AppData\Local\BraveSoftware\Brave-Browser\User Data"), winUser));
                    roots.Add((Path.Combine(userDir, @"AppData\Local\Vivaldi\User Data"), winUser));
                    roots.Add((Path.Combine(userDir, @"AppData\Local\Arc\User Data"), winUser));
                    roots.Add((Path.Combine(userDir, @"AppData\Local\Yandex\YandexBrowser\User Data"), winUser));
                    roots.Add((Path.Combine(userDir, @"AppData\Roaming\Opera Software\Opera Stable"), winUser));
                    roots.Add((Path.Combine(userDir, @"AppData\Roaming\Opera Software\Opera GX Stable"), winUser));
                }
            }
        }
        catch { /* ignore */ }

        try
        {
            var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            var roaming = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            var user = Environment.UserName ?? "";
            if (!string.IsNullOrWhiteSpace(local))
            {
                roots.Add((Path.Combine(local, @"Google\Chrome\User Data"), user));
                roots.Add((Path.Combine(local, @"Microsoft\Edge\User Data"), user));
                roots.Add((Path.Combine(local, @"Vivaldi\User Data"), user));
                roots.Add((Path.Combine(local, @"Arc\User Data"), user));
                roots.Add((Path.Combine(local, @"Yandex\YandexBrowser\User Data"), user));
            }
            if (!string.IsNullOrWhiteSpace(roaming))
            {
                roots.Add((Path.Combine(roaming, @"Opera Software\Opera Stable"), user));
                roots.Add((Path.Combine(roaming, @"Opera Software\Opera GX Stable"), user));
            }
        }
        catch { /* ignore */ }

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (root, user) in roots)
        {
            if (!Directory.Exists(root)) continue;
            // Opera (and some Chromium forks) keep History at profile root.
            var rootHist = Path.Combine(root, "History");
            if (File.Exists(rootHist) && seen.Add(rootHist))
                yield return (rootHist, user ?? "");
            string[] profiles;
            try { profiles = Directory.GetDirectories(root); }
            catch { continue; }
            foreach (var profile in profiles)
            {
                var hist = Path.Combine(profile, "History");
                if (!File.Exists(hist) || !seen.Add(hist)) continue;
                yield return (hist, user ?? "");
            }
        }
    }

    private static IEnumerable<Hit> QueryDb(string historyPath, string windowsUser, long sinceWebkit, int limit)
    {
        var tmp = Path.Combine(Path.GetTempPath(), "arnet-hist-" + Guid.NewGuid().ToString("N") + ".db");
        try
        {
            File.Copy(historyPath, tmp, overwrite: true);
            TryCopy(historyPath + "-wal", tmp + "-wal");
            TryCopy(historyPath + "-shm", tmp + "-shm");

            var cs = new SqliteConnectionStringBuilder
            {
                DataSource = tmp,
                Mode = SqliteOpenMode.ReadOnly,
                Cache = SqliteCacheMode.Shared,
            }.ToString();

            using var conn = new SqliteConnection(cs);
            conn.Open();
            List<Hit> rows;
            try
            {
                using var cmd = conn.CreateCommand();
                // Prefer visits.visit_duration (µs) for real dwell time.
                cmd.CommandText =
                    "SELECT u.url, COALESCE(u.title,''), COUNT(v.id), MAX(v.visit_time), " +
                    "COALESCE(SUM(CASE WHEN v.visit_duration > 0 THEN v.visit_duration ELSE 0 END), 0) " +
                    "FROM visits v JOIN urls u ON u.id = v.url " +
                    "WHERE v.visit_time >= $since AND u.url LIKE 'http%' " +
                    "GROUP BY u.id ORDER BY MAX(v.visit_time) DESC LIMIT $lim";
                cmd.Parameters.AddWithValue("$since", sinceWebkit);
                cmd.Parameters.AddWithValue("$lim", limit);
                rows = ReadHits(cmd, windowsUser).ToList();
            }
            catch
            {
                using var cmd = conn.CreateCommand();
                cmd.CommandText =
                    "SELECT url, title, visit_count, last_visit_time, 0 FROM urls " +
                    "WHERE last_visit_time >= $since AND url LIKE 'http%' " +
                    "ORDER BY last_visit_time DESC LIMIT $lim";
                cmd.Parameters.AddWithValue("$since", sinceWebkit);
                cmd.Parameters.AddWithValue("$lim", limit);
                rows = ReadHits(cmd, windowsUser).ToList();
            }
            foreach (var h in rows) yield return h;
        }
        finally
        {
            TryDelete(tmp);
            TryDelete(tmp + "-wal");
            TryDelete(tmp + "-shm");
        }
    }

    private static IEnumerable<Hit> ReadHits(SqliteCommand cmd, string windowsUser)
    {
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            var url = r.IsDBNull(0) ? "" : r.GetString(0);
            var title = r.IsDBNull(1) ? "" : r.GetString(1);
            var visits = r.IsDBNull(2) ? 1 : Math.Max(1, Convert.ToInt32(r.GetValue(2)));
            var webkit = r.IsDBNull(3) ? 0L : Convert.ToInt64(r.GetValue(3));
            var durationUs = r.FieldCount > 4 && !r.IsDBNull(4) ? Convert.ToInt64(r.GetValue(4)) : 0L;
            if (!Uri.TryCreate(url, UriKind.Absolute, out var uri)) continue;
            var host = uri.Host.Trim().Trim('.').ToLowerInvariant();
            if (host.Length < 3 || host.Length > 253) continue;
            if (host.EndsWith(".local", StringComparison.OrdinalIgnoreCase)) continue;
            var last = WebkitEpoch.AddTicks(webkit * 10); // µs → 100ns ticks
            if (last.Kind == DateTimeKind.Unspecified)
                last = DateTime.SpecifyKind(last, DateTimeKind.Utc);
            var activeSec = durationUs > 0
                ? (int)Math.Clamp(durationUs / 1_000_000L, 1, 8 * 3600)
                : 0;
            yield return new Hit(
                host,
                Trunc(title, 180),
                Trunc(url, 500),
                Math.Min(visits, 50),
                new DateTimeOffset(last),
                Trunc(windowsUser ?? "", 64),
                activeSec);
        }
    }

    private static void TryCopy(string src, string dst)
    {
        try { if (File.Exists(src)) File.Copy(src, dst, overwrite: true); } catch { /* ignore */ }
    }

    private static void TryDelete(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); } catch { /* ignore */ }
    }

    private static string Trunc(string s, int n)
    {
        s = (s ?? "").Trim();
        return s.Length <= n ? s : s[..n];
    }
}
