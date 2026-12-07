using System.Linq;
using System.Runtime.Versioning;

namespace ArNet.Agent.DataGuard;

/// <summary>
/// Watches removable volumes for create/modify/delete/rename (DataGuard file-audit light).
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class UsbFileAuditor : IDisposable
{
    private readonly ILogger _log;
    private readonly object _gate = new();
    private readonly List<Activity.UsbFileEventDto> _events = new();
    private readonly List<FileSystemWatcher> _watchers = new();
    private readonly HashSet<string> _roots = new(StringComparer.OrdinalIgnoreCase);
    private DateTimeOffset _lastRescan = DateTimeOffset.MinValue;

    /// <summary>Optional allowlist prefixes from DataGuard ACL path_prefix (Wave 12).</summary>
    public static string[] PathPrefixes { get; private set; } = Array.Empty<string>();

    /// <summary>Paths excluded from file-audit when matching ACL deny_paths (Wave 12).</summary>
    public static string[] DenyPathPrefixes { get; private set; } = Array.Empty<string>();

    public static void ConfigurePathFilters(IEnumerable<string>? pathPrefixes, IEnumerable<string>? denyPaths)
    {
        PathPrefixes = (pathPrefixes ?? Array.Empty<string>())
            .Select(p => (p ?? "").Trim())
            .Where(p => p.Length > 0)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(64)
            .ToArray();
        DenyPathPrefixes = (denyPaths ?? Array.Empty<string>())
            .Select(p => (p ?? "").Trim())
            .Where(p => p.Length > 0)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(64)
            .ToArray();
    }

    public UsbFileAuditor(ILogger log) => _log = log;

    public void Tick(string account)
    {
        if ((DateTimeOffset.UtcNow - _lastRescan).TotalSeconds < 30) return;
        _lastRescan = DateTimeOffset.UtcNow;
        ResyncWatchers(account);
    }

    public List<Activity.UsbFileEventDto> Drain()
    {
        lock (_gate)
        {
            var copy = _events.ToList();
            _events.Clear();
            return copy;
        }
    }

    private void ResyncWatchers(string account)
    {
        var removable = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            foreach (var d in DriveInfo.GetDrives())
            {
                try
                {
                    if (!d.IsReady) continue;
                    // Removable USB + network shares (Ar-Net DataGuard: portable + network share ops).
                if (d.DriveType is not (DriveType.Removable or DriveType.Network)) continue;
                    removable.Add(d.RootDirectory.FullName.TrimEnd('\\') + "\\");
                }
                catch { /* ignore */ }
            }
        }
        catch (Exception ex) { _log.LogDebug(ex, "USB drive enum failed"); }

        foreach (var gone in _roots.Where(r => !removable.Contains(r)).ToList())
            StopWatcher(gone);
        foreach (var root in removable.Where(r => !_roots.Contains(r)))
            StartWatcher(root, account);
    }

    private void StartWatcher(string root, string account)
    {
        try
        {
            var w = new FileSystemWatcher(root)
            {
                IncludeSubdirectories = true,
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName | NotifyFilters.LastWrite | NotifyFilters.Size,
                InternalBufferSize = 64 * 1024,
                EnableRaisingEvents = true,
            };
            void OnEvt(string op, FileSystemEventArgs e) => Add(root, e.FullPath, op, account);
            w.Created += (_, e) => OnEvt("create", e);
            w.Changed += (_, e) => OnEvt("modify", e);
            w.Deleted += (_, e) => OnEvt("delete", e);
            w.Renamed += (_, e) => Add(root, e.FullPath, "rename", account);
            w.Error += (_, e) => _log.LogDebug(e.GetException(), "USB watcher error on {Root}", root);
            _watchers.Add(w);
            _roots.Add(root);
            _log.LogInformation("DataGuard file-audit: watching {Root}", root);
        }
        catch (Exception ex)
        {
            _log.LogDebug(ex, "Cannot watch {Root}", root);
        }
    }

    private void StopWatcher(string root)
    {
        _roots.Remove(root);
        for (var i = _watchers.Count - 1; i >= 0; i--)
        {
            if (!string.Equals(_watchers[i].Path, root, StringComparison.OrdinalIgnoreCase)) continue;
            try { _watchers[i].EnableRaisingEvents = false; _watchers[i].Dispose(); } catch { /* ignore */ }
            _watchers.RemoveAt(i);
        }
    }

    private void Add(string root, string path, string op, string account)
    {
        if (string.IsNullOrWhiteSpace(path)) return;
        if (PathPrefixes.Length > 0 && !PathPrefixes.Any(p => path.StartsWith(p, StringComparison.OrdinalIgnoreCase)))
            return;
        if (DenyPathPrefixes.Any(p => path.StartsWith(p, StringComparison.OrdinalIgnoreCase)))
            return;
        long bytes = 0;
        try { if (File.Exists(path)) bytes = new FileInfo(path).Length; } catch { /* ignore */ }
        lock (_gate)
        {
            _events.Add(new Activity.UsbFileEventDto
            {
                ObservedAt = DateTimeOffset.UtcNow.ToString("o"),
                DeviceId = root.TrimEnd('\\'),
                Path = Trunc(path, 400),
                Operation = op,
                Bytes = bytes,
                Account = account ?? "",
            });
            if (_events.Count > 800) _events.RemoveRange(0, _events.Count - 600);
        }
    }

    private static string Trunc(string s, int n) => s.Length <= n ? s : s[..n];

    public void Dispose()
    {
        foreach (var w in _watchers)
        {
            try { w.EnableRaisingEvents = false; w.Dispose(); } catch { /* ignore */ }
        }
        _watchers.Clear();
        _roots.Clear();
    }
}
