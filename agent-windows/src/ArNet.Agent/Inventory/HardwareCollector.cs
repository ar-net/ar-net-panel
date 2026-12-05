using System.Management;
using System.Net.NetworkInformation;
using System.Runtime.Versioning;
using Microsoft.Win32;

namespace ArNet.Agent.Inventory;

/// <summary>Detailed hardware snapshot (motherboard, CPU, RAM modules, GPU, NICs, disk model/serial).</summary>
public static class HardwareCollector
{
    public static Dictionary<string, object?> Collect()
    {
        var hw = new Dictionary<string, object?>
        {
            ["cpu"] = Cpu(),
            ["motherboard"] = Motherboard(),
            ["memory_modules"] = MemoryModules(),
            ["gpus"] = Gpus(),
            ["adapters"] = Adapters(),
            ["physical_disks"] = PhysicalDisks(),
        };
        return hw;
    }

    private static Dictionary<string, object?> Cpu()
    {
        var d = new Dictionary<string, object?>
        {
            ["count"] = Environment.ProcessorCount,
            ["name"] = "",
            ["cores"] = null,
            ["logical"] = Environment.ProcessorCount,
        };
        if (!OperatingSystem.IsWindows()) return d;
        try
        {
            using var k = Registry.LocalMachine.OpenSubKey(@"HARDWARE\DESCRIPTION\System\CentralProcessor\0");
            d["name"] = (k?.GetValue("ProcessorNameString") as string)?.Trim() ?? "";
        }
        catch { /* ignore */ }
        foreach (var row in Wmi("Win32_Processor", "Name", "NumberOfCores", "NumberOfLogicalProcessors", "MaxClockSpeed"))
        {
            if (row.TryGetValue("Name", out var n) && n is string sn && sn.Length > 0) d["name"] = sn.Trim();
            if (row.TryGetValue("NumberOfCores", out var c)) d["cores"] = c;
            if (row.TryGetValue("NumberOfLogicalProcessors", out var l)) d["logical"] = l;
            if (row.TryGetValue("MaxClockSpeed", out var mhz)) d["mhz"] = mhz;
            break;
        }
        return d;
    }

    private static Dictionary<string, object?> Motherboard()
    {
        var d = new Dictionary<string, object?> { ["manufacturer"] = "", ["product"] = "", ["serial"] = "", ["bios"] = "" };
        if (!OperatingSystem.IsWindows()) return d;
        foreach (var row in Wmi("Win32_BaseBoard", "Manufacturer", "Product", "SerialNumber"))
        {
            d["manufacturer"] = Str(row, "Manufacturer");
            d["product"] = Str(row, "Product");
            d["serial"] = Str(row, "SerialNumber");
            break;
        }
        foreach (var row in Wmi("Win32_BIOS", "SMBIOSBIOSVersion", "Manufacturer", "ReleaseDate"))
        {
            d["bios"] = Str(row, "SMBIOSBIOSVersion");
            d["bios_manufacturer"] = Str(row, "Manufacturer");
            d["bios_date"] = Str(row, "ReleaseDate");
            break;
        }
        return d;
    }

    private static List<Dictionary<string, object?>> MemoryModules()
    {
        var list = new List<Dictionary<string, object?>>();
        if (!OperatingSystem.IsWindows()) return list;
        foreach (var row in Wmi("Win32_PhysicalMemory", "Capacity", "Speed", "Manufacturer", "PartNumber", "SerialNumber", "DeviceLocator"))
        {
            long cap = 0;
            if (row.TryGetValue("Capacity", out var c))
            {
                try { cap = Convert.ToInt64(c); } catch { /* ignore */ }
            }
            list.Add(new Dictionary<string, object?>
            {
                ["size_gb"] = Math.Round(cap / 1e9, 1),
                ["speed_mhz"] = row.TryGetValue("Speed", out var sp) ? sp : null,
                ["manufacturer"] = Str(row, "Manufacturer"),
                ["part"] = Str(row, "PartNumber"),
                ["serial"] = Str(row, "SerialNumber"),
                ["slot"] = Str(row, "DeviceLocator"),
            });
            if (list.Count >= 32) break;
        }
        return list;
    }

    private static List<Dictionary<string, object?>> Gpus()
    {
        var list = new List<Dictionary<string, object?>>();
        if (!OperatingSystem.IsWindows()) return list;
        foreach (var row in Wmi("Win32_VideoController", "Name", "AdapterRAM", "DriverVersion"))
        {
            long ram = 0;
            if (row.TryGetValue("AdapterRAM", out var r))
            {
                try { ram = Convert.ToInt64(r); } catch { /* ignore */ }
            }
            list.Add(new Dictionary<string, object?>
            {
                ["name"] = Str(row, "Name"),
                ["vram_mb"] = ram > 0 ? ram / (1024 * 1024) : null,
                ["driver"] = Str(row, "DriverVersion"),
            });
            if (list.Count >= 8) break;
        }
        return list;
    }

    private static List<Dictionary<string, object?>> Adapters()
    {
        var list = new List<Dictionary<string, object?>>();
        try
        {
            foreach (var n in NetworkInterface.GetAllNetworkInterfaces()
                         .Where(x => x.NetworkInterfaceType != NetworkInterfaceType.Loopback)
                         .Take(24))
            {
                var ips = n.GetIPProperties().UnicastAddresses
                    .Where(a => a.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                    .Select(a => a.Address.ToString()).ToList();
                list.Add(new Dictionary<string, object?>
                {
                    ["name"] = n.Name,
                    ["description"] = n.Description,
                    ["mac"] = BitConverter.ToString(n.GetPhysicalAddress().GetAddressBytes()).Replace("-", ":"),
                    ["status"] = n.OperationalStatus.ToString(),
                    ["speed_mbps"] = n.Speed > 0 ? n.Speed / 1_000_000 : null,
                    ["ipv4"] = string.Join(", ", ips),
                });
            }
        }
        catch { /* ignore */ }
        return list;
    }

    private static List<Dictionary<string, object?>> PhysicalDisks()
    {
        var list = new List<Dictionary<string, object?>>();
        if (!OperatingSystem.IsWindows()) return list;
        foreach (var row in Wmi("Win32_DiskDrive", "Model", "SerialNumber", "Size", "InterfaceType", "MediaType"))
        {
            long size = 0;
            if (row.TryGetValue("Size", out var s))
            {
                try { size = Convert.ToInt64(s); } catch { /* ignore */ }
            }
            list.Add(new Dictionary<string, object?>
            {
                ["model"] = Str(row, "Model"),
                ["serial"] = Str(row, "SerialNumber"),
                ["size_gb"] = size > 0 ? Math.Round(size / 1e9, 1) : null,
                ["interface"] = Str(row, "InterfaceType"),
                ["media"] = Str(row, "MediaType"),
            });
            if (list.Count >= 16) break;
        }
        return list;
    }

    private static string Str(Dictionary<string, object?> row, string key)
        => row.TryGetValue(key, out var v) && v != null ? Convert.ToString(v)?.Trim() ?? "" : "";

    [SupportedOSPlatform("windows")]
    private static List<Dictionary<string, object?>> Wmi(string className, params string[] props)
    {
        var list = new List<Dictionary<string, object?>>();
        if (!OperatingSystem.IsWindows()) return list;
        try
        {
            var q = "SELECT " + string.Join(",", props) + " FROM " + className;
            using var searcher = new ManagementObjectSearcher(q);
            using var results = searcher.Get();
            foreach (ManagementBaseObject obj in results)
            {
                using (obj)
                {
                    var row = new Dictionary<string, object?>();
                    foreach (var p in props)
                    {
                        try { row[p] = obj[p]; }
                        catch { row[p] = null; }
                    }
                    list.Add(row);
                }
            }
        }
        catch
        {
            /* WMI unavailable */
        }
        return list;
    }
}
