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
            using var searcher = new ManagementObjectSearcher(
                "SELECT Model, Status, Size, DeviceID, SerialNumber FROM Win32_DiskDrive");
            using var results = searcher.Get();
            foreach (ManagementBaseObject obj in results)
            {
                using (obj)
                {
                    list.Add(new Dictionary<string, object?>
                    {
                        ["model"] = Convert.ToString(obj["Model"])?.Trim() ?? "",
                        ["serial"] = Convert.ToString(obj["SerialNumber"])?.Trim() ?? "",
                        ["device_id"] = Convert.ToString(obj["DeviceID"])?.Trim() ?? "",
                        ["status"] = Convert.ToString(obj["Status"])?.Trim() ?? "",
                        ["size_gb"] = obj["Size"] != null ? Math.Round(Convert.ToInt64(obj["Size"]) / 1e9, 1) : null,
                        ["predict_failure"] = null,
                        ["predict_reason"] = null,
                    });
                }
            }
        }
        catch { /* ignore */ }

        // Failure prediction from storage miniport (when driver exposes MSStorageDriver_*).
        try
        {
            using var pred = new ManagementObjectSearcher(
                @"root\wmi",
                "SELECT InstanceName, PredictFailure, Reason FROM MSStorageDriver_FailurePredictStatus");
            var preds = new List<(string Instance, bool Fail, uint Reason)>();
            foreach (ManagementBaseObject obj in pred.Get())
            {
                using (obj)
                {
                    var inst = Convert.ToString(obj["InstanceName"])?.Trim() ?? "";
                    var fail = obj["PredictFailure"] is bool b && b;
                    var reason = obj["Reason"] is null ? 0u : Convert.ToUInt32(obj["Reason"]);
                    if (inst.Length > 0)
                        preds.Add((inst, fail, reason));
                }
            }

            if (preds.Count > 0 && list.Count > 0)
            {
                // Best-effort match by serial/model fragment in InstanceName; else zip by index.
                for (var i = 0; i < list.Count; i++)
                {
                    var serial = (list[i]["serial"] as string) ?? "";
                    var model = (list[i]["model"] as string) ?? "";
                    var hit = preds.FirstOrDefault(p =>
                        (serial.Length >= 4 && p.Instance.Contains(serial, StringComparison.OrdinalIgnoreCase)) ||
                        (model.Length >= 4 && p.Instance.Contains(model, StringComparison.OrdinalIgnoreCase)));
                    if (hit.Instance is null && i < preds.Count)
                        hit = preds[i];
                    if (hit.Instance is null) continue;
                    list[i]["predict_failure"] = hit.Fail;
                    list[i]["predict_reason"] = hit.Reason;
                }
            }
        }
        catch { /* WMI class may be absent on VMs / some controllers */ }

        return list;
    }
}
