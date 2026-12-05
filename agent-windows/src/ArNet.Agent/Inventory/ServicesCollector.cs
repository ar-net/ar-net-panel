using System.Diagnostics;
using System.Management;
using System.Runtime.Versioning;
using System.ServiceProcess;

namespace ArNet.Agent.Inventory;

/// <summary>Windows services + top processes (read-only inventory).</summary>
public static class ServicesCollector
{
    public static Dictionary<string, object?> Collect()
    {
        return new Dictionary<string, object?>
        {
            ["services"] = Services(),
            ["processes"] = TopProcesses(),
            ["smart"] = SmartHealth(),
        };
    }

    private static List<Dictionary<string, object?>> Services()
    {
        var list = new List<Dictionary<string, object?>>();
        if (!OperatingSystem.IsWindows()) return list;
        try
        {
            foreach (var s in ServiceController.GetServices().Take(400))
            {
                using (s)
                {
                    list.Add(new Dictionary<string, object?>
                    {
                        ["name"] = s.ServiceName,
                        ["display"] = s.DisplayName,
                        ["status"] = s.Status.ToString(),
                        ["start"] = SafeStart(s),
                    });
                }
            }
            list.Sort((a, b) => string.Compare(a["name"] as string, b["name"] as string, StringComparison.OrdinalIgnoreCase));
        }
        catch { /* ignore */ }
        return list;
    }

    private static string SafeStart(ServiceController s)
    {
        try { return s.StartType.ToString(); } catch { return ""; }
    }

    private static List<Dictionary<string, object?>> TopProcesses()
    {
        var list = new List<Dictionary<string, object?>>();
        try
        {
            list = Process.GetProcesses()
                .Select(p =>
                {
                    try
                    {
                        return new Dictionary<string, object?>
                        {
                            ["name"] = p.ProcessName,
                            ["pid"] = p.Id,
                            ["ws_mb"] = Math.Round(p.WorkingSet64 / 1e6, 1),
                        };
                    }
                    catch { return null; }
                    finally { try { p.Dispose(); } catch { /* ignore */ } }
                })
                .Where(x => x != null)
                .Cast<Dictionary<string, object?>>()
                .OrderByDescending(x => x["ws_mb"] as double? ?? 0)
                .Take(25)
                .ToList();
        }
        catch { /* ignore */ }
        return list;
    }

    [SupportedOSPlatform("windows")]
    private static List<Dictionary<string, object?>> SmartHealth()
    {
        var list = new List<Dictionary<string, object?>>();
        if (!OperatingSystem.IsWindows()) return list;
        try
        {
            using var searcher = new ManagementObjectSearcher("SELECT Model, Status, Size FROM Win32_DiskDrive");
            using var results = searcher.Get();
            foreach (ManagementBaseObject obj in results)
            {
                using (obj)
                {
                    list.Add(new Dictionary<string, object?>
                    {
                        ["model"] = Convert.ToString(obj["Model"])?.Trim() ?? "",
                        ["status"] = Convert.ToString(obj["Status"])?.Trim() ?? "",
                        ["size_gb"] = obj["Size"] != null ? Math.Round(Convert.ToInt64(obj["Size"]) / 1e9, 1) : null,
                    });
                }
            }
        }
        catch { /* ignore */ }
        return list;
    }
}
