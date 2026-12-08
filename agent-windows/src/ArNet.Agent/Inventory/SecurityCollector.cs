using System.Management;
using System.Runtime.Versioning;
using Microsoft.Win32;

namespace ArNet.Agent.Inventory;

/// <summary>DataGuard-light: BitLocker volume status, Windows Firewall profiles, removable USB devices.</summary>
[SupportedOSPlatform("windows")]
public static class SecurityCollector
{
    public static Dictionary<string, object?> Collect()
    {
        return new Dictionary<string, object?>
        {
            ["bitlocker"] = BitLocker(),
            ["firewall"] = Firewall(),
            ["antivirus"] = Antivirus(),
            ["usb_devices"] = UsbDevices(),
        };
    }

    private static List<Dictionary<string, object?>> Antivirus()
    {
        var list = new List<Dictionary<string, object?>>();
        try
        {
            foreach (var row in Wmi("ROOT\\SecurityCenter2", "AntivirusProduct",
                         "displayName", "productState", "pathToSignedProductExe"))
            {
                var stateRaw = Str(row, "productState");
                var state = 0;
                _ = int.TryParse(stateRaw, out state);
                // productState bit 12 (0x1000) ≈ enabled; bit 16 (0x10000) ≈ up to date (common heuristic).
                var enabled = (state & 0x1000) != 0;
                var upToDate = (state & 0x10000) == 0;
                list.Add(new()
                {
                    ["name"] = Trunc(Str(row, "displayName"), 200),
                    ["enabled"] = enabled,
                    ["up_to_date"] = upToDate,
                    ["product_state"] = stateRaw,
                    ["path"] = Trunc(Str(row, "pathToSignedProductExe"), 260),
                });
            }
        }
        catch { /* SecurityCenter2 may be unavailable on Server SKUs */ }
        return list;
    }

    private static List<Dictionary<string, object?>> BitLocker()
    {
        var list = new List<Dictionary<string, object?>>();
        try
        {
            foreach (var row in Wmi("ROOT\\CIMV2\\Security\\MicrosoftVolumeEncryption",
                         "Win32_EncryptableVolume", "DriveLetter", "ProtectionStatus", "ConversionStatus"))
            {
                list.Add(new()
                {
                    ["drive"] = Str(row, "DriveLetter"),
                    ["protection"] = Str(row, "ProtectionStatus"), // 0 off, 1 on
                    ["conversion"] = Str(row, "ConversionStatus"),
                    ["protected"] = Str(row, "ProtectionStatus") == "1",
                });
            }
        }
        catch { /* BitLocker WMI may be unavailable */ }
        if (list.Count == 0)
        {
            // Fallback: fixed drives without encryption info
            try
            {
                foreach (var d in DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Fixed && d.IsReady).Take(8))
                    list.Add(new() { ["drive"] = d.Name, ["protection"] = "unknown", ["protected"] = null });
            }
            catch { }
        }
        return list;
    }

    private static Dictionary<string, object?> Firewall()
    {
        var d = new Dictionary<string, object?> { ["domain"] = "unknown", ["private"] = "unknown", ["public"] = "unknown", ["enabled"] = null };
        try
        {
            using var k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy");
            if (k is null) return d;
            d["domain"] = ProfileEnabled(k, "DomainProfile");
            d["private"] = ProfileEnabled(k, "StandardProfile");
            d["public"] = ProfileEnabled(k, "PublicProfile");
            var anyOn = new[] { d["domain"], d["private"], d["public"] }.Any(v => v is true);
            var anyOff = new[] { d["domain"], d["private"], d["public"] }.Any(v => v is false);
            d["enabled"] = anyOn && !anyOff ? true : anyOn ? "partial" : false;
        }
        catch { }
        return d;
    }

    private static object? ProfileEnabled(RegistryKey root, string name)
    {
        try
        {
            using var p = root.OpenSubKey(name);
            if (p?.GetValue("EnableFirewall") is int i) return i != 0;
            if (p?.GetValue("EnableFirewall") is long l) return l != 0;
        }
        catch { }
        return "unknown";
    }

    private static List<Dictionary<string, object?>> UsbDevices()
    {
        var list = new List<Dictionary<string, object?>>();
        try
        {
            foreach (var row in Wmi("ROOT\\CIMV2", "Win32_DiskDrive", "DeviceID", "Model", "InterfaceType", "PNPDeviceID", "MediaType", "Size"))
            {
                var iface = Str(row, "InterfaceType");
                var pnp = Str(row, "PNPDeviceID");
                var media = Str(row, "MediaType");
                var isRemovable = iface.Contains("USB", StringComparison.OrdinalIgnoreCase)
                    || pnp.Contains("USBSTOR", StringComparison.OrdinalIgnoreCase)
                    || media.Contains("Removable", StringComparison.OrdinalIgnoreCase);
                if (!isRemovable) continue;
                list.Add(new()
                {
                    ["device_id"] = Trunc(pnp.Length > 0 ? pnp : Str(row, "DeviceID"), 200),
                    ["device_name"] = Trunc(Str(row, "Model"), 200),
                    ["device_class"] = "disk",
                    ["interface"] = iface,
                    ["size_gb"] = ParseSizeGb(row),
                });
            }
        }
        catch { }
        try
        {
            foreach (var d in DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Removable && d.IsReady).Take(16))
            {
                var id = "volume:" + d.Name;
                if (list.Any(x => string.Equals(x["device_id"] as string, id, StringComparison.OrdinalIgnoreCase))) continue;
                list.Add(new()
                {
                    ["device_id"] = id,
                    ["device_name"] = Trunc(d.VolumeLabel.Length > 0 ? d.VolumeLabel : d.Name, 200),
                    ["device_class"] = "volume",
                    ["interface"] = "Removable",
                    ["size_gb"] = Math.Round(d.TotalSize / 1e9, 1),
                });
            }
        }
        catch { }
        return list;
    }

    private static double? ParseSizeGb(ManagementBaseObject row)
    {
        try
        {
            if (row["Size"] is ulong u) return Math.Round(u / 1e9, 1);
            if (row["Size"] is string s && ulong.TryParse(s, out var n)) return Math.Round(n / 1e9, 1);
        }
        catch { }
        return null;
    }

    private static IEnumerable<ManagementBaseObject> Wmi(string scope, string cls, params string[] props)
    {
        using var searcher = new ManagementObjectSearcher(scope, "SELECT " + string.Join(",", props) + " FROM " + cls);
        foreach (ManagementBaseObject o in searcher.Get())
            yield return o;
    }

    private static string Str(ManagementBaseObject row, string prop)
    {
        try { return row[prop]?.ToString()?.Trim() ?? ""; } catch { return ""; }
    }

    private static string Trunc(string s, int n) => s.Length <= n ? s : s[..n];
}
