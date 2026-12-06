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

        // FailurePredictData → common ATA SMART attrs (temp / reallocated / power-on hours).
        try
        {
            using var data = new ManagementObjectSearcher(
                @"root\wmi",
                "SELECT InstanceName, VendorSpecific FROM MSStorageDriver_FailurePredictData");
            var attrs = new List<(string Instance, Dictionary<string, object?> Attr)>();
            foreach (ManagementBaseObject obj in data.Get())
            {
                using (obj)
                {
                    var inst = Convert.ToString(obj["InstanceName"])?.Trim() ?? "";
                    if (obj["VendorSpecific"] is not byte[] raw || raw.Length < 2) continue;
                    var parsed = ParseAtaSmart(raw);
                    if (parsed.Count > 0)
                        attrs.Add((inst, parsed));
                }
            }
            if (attrs.Count > 0 && list.Count > 0)
            {
                for (var i = 0; i < list.Count; i++)
                {
                    var serial = (list[i]["serial"] as string) ?? "";
                    var model = (list[i]["model"] as string) ?? "";
                    var hit = attrs.FirstOrDefault(p =>
                        (serial.Length >= 4 && p.Instance.Contains(serial, StringComparison.OrdinalIgnoreCase)) ||
                        (model.Length >= 4 && p.Instance.Contains(model, StringComparison.OrdinalIgnoreCase)));
                    if (hit.Instance is null && i < attrs.Count)
                        hit = attrs[i];
                    if (hit.Instance is null) continue;
                    foreach (var kv in hit.Attr)
                        list[i][kv.Key] = kv.Value;
                }
            }
        }
        catch { /* optional WMI */ }

        return list;
    }

    /// <summary>Parse ATA SMART attribute table from VendorSpecific blob (best-effort).</summary>
    private static Dictionary<string, object?> ParseAtaSmart(byte[] raw)
    {
        var outDict = new Dictionary<string, object?>();
        // Attribute entries typically start at offset 2, 12 bytes each: id, flags, value, worst, raw[6]
        for (var off = 2; off + 11 < raw.Length && off < 362; off += 12)
        {
            var id = raw[off];
            if (id == 0) continue;
            long rawVal = raw[off + 5] | (raw[off + 6] << 8) | (raw[off + 7] << 16) | ((long)raw[off + 8] << 24);
            switch (id)
            {
                case 5: // Reallocated Sector Count
                    outDict["smart_reallocated"] = rawVal;
                    break;
                case 9: // Power-On Hours
                    outDict["smart_power_on_hours"] = rawVal;
                    break;
                case 194: // Temperature Celsius (often raw[0])
                case 190:
                    outDict["smart_temperature_c"] = raw[off + 5];
                    break;
            }
        }
        return outDict;
    }
}
