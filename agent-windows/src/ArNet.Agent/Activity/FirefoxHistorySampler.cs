using Microsoft.Data.Sqlite;

namespace ArNet.Agent.Activity;

/// <summary>
/// Reads recent Firefox places.sqlite (copy-on-read) into the same Hit model as Chromium.
/// </summary>
internal static class FirefoxHistorySampler
{
    public static IReadOnlyList<ChromiumHistorySampler.Hit> SampleRecent(TimeSpan lookback, int limit = 80)
    {
        var hits = new List<ChromiumHistorySampler.Hit>();
        if (!OperatingSystem.IsWindows()) return hits;
        var sinceUnixUs = new DateTimeOffset(DateTime.UtcNow.Subtract(lookback)).ToUnixTimeMilliseconds() * 1000L;
        foreach (var (db, windowsUser) in DiscoverPlacesDbs().Take(8))
        {
            try
            {
                foreach (var h in QueryDb(db, windowsUser, sinceUnixUs, Math.Max(15, limit / 2)))
                {
                    hits.Add(h);
                    if (hits.Count >= limit) return hits;
                }
            }
            catch { /* locked / corrupt */ }
        }
        return hits;
    }

    private static List<(string Path, string WindowsUser)> DiscoverPlacesDbs()
    {
        var list = new List<(string Path, string WindowsUser)>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            var users = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Users");
            if (!Directory.Exists(users)) return list;
            var machine = Environment.MachineName ?? "";
            foreach (var userDir in Directory.EnumerateDirectories(users))
            {
                var name = Path.GetFileName(userDir);
                if (name is "Public" or "Default" or "Default User" or "All Users") continue;
                var winUser = string.IsNullOrWhiteSpace(machine) ? name : machine + "\\" + name;
                var profiles = Path.Combine(userDir, @"AppData\Roaming\Mozilla\Firefox\Profiles");
                if (!Directory.Exists(profiles)) continue;
                foreach (var profile in Directory.EnumerateDirectories(profiles))
                {
                    var places = Path.Combine(profile, "places.sqlite");
                    if (!File.Exists(places) || !seen.Add(places)) continue;
                    list.Add((places, winUser));
                }
            }
        }
        catch { /* ignore */ }
        return list;
    }

    private static IEnumerable<ChromiumHistorySampler.Hit> QueryDb(string placesPath, string windowsUser, long sinceUnixUs, int limit)
    {
        var tmp = Path.Combine(Path.GetTempPath(), "arnet-ff-" + Guid.NewGuid().ToString("N") + ".db");
        try
        {
            File.Copy(placesPath, tmp, overwrite: true);
            TryCopy(placesPath + "-wal", tmp + "-wal");
            TryCopy(placesPath + "-shm", tmp + "-shm");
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
                "SELECT p.url, COALESCE(p.title,''), COALESCE(p.visit_count,1), COALESCE(p.last_visit_date,0) " +
                "FROM moz_places p WHERE p.last_visit_date >= $since AND p.url LIKE 'http%' " +
                "ORDER BY p.last_visit_date DESC LIMIT $lim";
            cmd.Parameters.AddWithValue("$since", sinceUnixUs);
            cmd.Parameters.AddWithValue("$lim", limit);
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                var url = r.IsDBNull(0) ? "" : r.GetString(0);
                var title = r.IsDBNull(1) ? "" : r.GetString(1);
                var visits = r.IsDBNull(2) ? 1 : r.GetInt32(2);
                var us = r.IsDBNull(3) ? 0L : r.GetInt64(3);
                if (url.Length == 0) continue;
                string host;
                try { host = new Uri(url).Host; }
                catch { continue; }
                if (string.IsNullOrWhiteSpace(host)) continue;
                var last = DateTimeOffset.FromUnixTimeMilliseconds(us / 1000);
                yield return new ChromiumHistorySampler.Hit(host, title, url, visits, last, windowsUser);
            }
        }
        finally
        {
            try { File.Delete(tmp); } catch { /* ignore */ }
            try { File.Delete(tmp + "-wal"); } catch { /* ignore */ }
            try { File.Delete(tmp + "-shm"); } catch { /* ignore */ }
        }
    }

    private static void TryCopy(string src, string dst)
    {
        try { if (File.Exists(src)) File.Copy(src, dst, overwrite: true); } catch { /* ignore */ }
    }
}
