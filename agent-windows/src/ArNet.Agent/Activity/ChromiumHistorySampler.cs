using System.Data;
using Microsoft.Data.Sqlite;

namespace ArNet.Agent.Activity;

/// <summary>
/// Reads recent Chrome/Edge History (copy-on-read) for host + title + URL (Axence WWW light).
/// </summary>
internal static class ChromiumHistorySampler
{
    // Chrome/WebKit epoch: microseconds since 1601-01-01 UTC.
    private static readonly DateTime WebkitEpoch = new(1601, 1, 1, 0, 0, 0, DateTimeKind.Utc);

    public sealed record Hit(string Host, string Title, string Url, int Visits, DateTimeOffset LastSeen);

    public static IReadOnlyList<Hit> SampleRecent(TimeSpan lookback, int limit = 120)
    {
        var hits = new List<Hit>();
        if (!OperatingSystem.IsWindows()) return hits;

        var sinceWebkit = (long)(DateTime.UtcNow.Subtract(lookback) - WebkitEpoch).TotalMicroseconds;
        foreach (var db in DiscoverHistoryDbs().Take(8))
        {
            try
            {
                foreach (var h in QueryDb(db, sinceWebkit, Math.Max(20, limit / 2)))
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

    private static IEnumerable<string> DiscoverHistoryDbs()
    {
        var roots = new List<string>();
        try
        {
            var users = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Users");
            if (Directory.Exists(users))
            {
                foreach (var userDir in Directory.EnumerateDirectories(users))
                {
                    var name = Path.GetFileName(userDir);
                    if (name is "Public" or "Default" or "Default User" or "All Users") continue;
                    roots.Add(Path.Combine(userDir, @"AppData\Local\Google\Chrome\User Data"));
                    roots.Add(Path.Combine(userDir, @"AppData\Local\Microsoft\Edge\User Data"));
                    roots.Add(Path.Combine(userDir, @"AppData\Local\BraveSoftware\Brave-Browser\User Data"));
                }
            }
        }
        catch { /* ignore */ }

        // Also current user (service may not enumerate others without rights).
        try
        {
            var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (!string.IsNullOrWhiteSpace(local))
            {
                roots.Add(Path.Combine(local, @"Google\Chrome\User Data"));
                roots.Add(Path.Combine(local, @"Microsoft\Edge\User Data"));
            }
        }
        catch { /* ignore */ }

        foreach (var root in roots.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (!Directory.Exists(root)) continue;
            string[] profiles;
            try { profiles = Directory.GetDirectories(root); }
            catch { continue; }
            foreach (var profile in profiles)
            {
                var hist = Path.Combine(profile, "History");
                if (File.Exists(hist))
                    yield return hist;
            }
        }
    }

    private static IEnumerable<Hit> QueryDb(string historyPath, long sinceWebkit, int limit)
    {
        var tmp = Path.Combine(Path.GetTempPath(), "arnet-hist-" + Guid.NewGuid().ToString("N") + ".db");
        try
        {
            File.Copy(historyPath, tmp, overwrite: true);
            // WAL sidecars optional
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
            using var cmd = conn.CreateCommand();
            cmd.CommandText =
                "SELECT url, title, visit_count, last_visit_time FROM urls " +
                "WHERE last_visit_time >= $since AND url LIKE 'http%' " +
                "ORDER BY last_visit_time DESC LIMIT $lim";
            cmd.Parameters.AddWithValue("$since", sinceWebkit);
            cmd.Parameters.AddWithValue("$lim", limit);
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                var url = r.IsDBNull(0) ? "" : r.GetString(0);
                var title = r.IsDBNull(1) ? "" : r.GetString(1);
                var visits = r.IsDBNull(2) ? 1 : Math.Max(1, r.GetInt32(2));
                var webkit = r.IsDBNull(3) ? 0L : r.GetInt64(3);
                if (!Uri.TryCreate(url, UriKind.Absolute, out var uri)) continue;
                var host = uri.Host.Trim().Trim('.').ToLowerInvariant();
                if (host.Length < 3 || host.Length > 253) continue;
                if (host.EndsWith(".local", StringComparison.OrdinalIgnoreCase)) continue;
                var last = WebkitEpoch.AddTicks(webkit * 10); // µs → 100ns ticks
                if (last.Kind == DateTimeKind.Unspecified)
                    last = DateTime.SpecifyKind(last, DateTimeKind.Utc);
                yield return new Hit(
                    host,
                    Trunc(title, 180),
                    Trunc(url, 500),
                    Math.Min(visits, 50),
                    new DateTimeOffset(last));
            }
        }
        finally
        {
            TryDelete(tmp);
            TryDelete(tmp + "-wal");
            TryDelete(tmp + "-shm");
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
