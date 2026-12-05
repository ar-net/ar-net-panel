using System.Management;
using System.Runtime.Versioning;

namespace ArNet.Agent.Inventory;

/// <summary>Local SMB / administrative shares via Win32_Share (Inventory parity).</summary>
public static class SharesCollector
{
    public static List<Dictionary<string, object?>> Collect()
    {
        if (!OperatingSystem.IsWindows()) return [];
        try { return CollectWindows(); }
        catch { return []; }
    }

    [SupportedOSPlatform("windows")]
    private static List<Dictionary<string, object?>> CollectWindows()
    {
        var list = new List<Dictionary<string, object?>>();
        try
        {
            using var searcher = new ManagementObjectSearcher("SELECT Name, Path, Type, Description, AllowMaximum, MaximumAllowed FROM Win32_Share");
            using var results = searcher.Get();
            foreach (ManagementBaseObject obj in results)
            {
                using (obj)
                {
                    var name = Convert.ToString(obj["Name"])?.Trim() ?? "";
                    if (name.Length == 0) continue;
                    var typeVal = 0;
                    try { typeVal = Convert.ToInt32(obj["Type"]); } catch { /* ignore */ }
                    list.Add(new Dictionary<string, object?>
                    {
                        ["name"] = name,
                        ["path"] = Convert.ToString(obj["Path"])?.Trim() ?? "",
                        ["type"] = ShareTypeLabel(typeVal),
                        ["type_code"] = typeVal,
                        ["description"] = Trunc(Convert.ToString(obj["Description"]), 160),
                        ["allow_maximum"] = obj["AllowMaximum"] is bool am && am,
                        ["max_users"] = obj["MaximumAllowed"] is null ? null : Convert.ToInt32(obj["MaximumAllowed"]),
                    });
                }
            }
        }
        catch
        {
            /* WMI unavailable */
        }
        return list.OrderBy(s => s["name"] as string ?? "", StringComparer.OrdinalIgnoreCase).Take(200).ToList();
    }

    private static string ShareTypeLabel(int type)
    {
        // Win32_Share.Type: low bits = disk/print/ipc/device; high bit 0x80000000 = special/admin.
        var kind = type & 0x0FFFFFFF;
        var special = (type & unchecked((int)0x80000000)) != 0;
        var baseLabel = kind switch
        {
            0 => "Disk",
            1 => "Print",
            2 => "Device",
            3 => "IPC",
            _ => "Other",
        };
        return special ? baseLabel + " (admin)" : baseLabel;
    }

    private static string Trunc(string? s, int n)
    {
        if (string.IsNullOrEmpty(s)) return "";
        s = s.Trim();
        return s.Length <= n ? s : s[..n];
    }
}
