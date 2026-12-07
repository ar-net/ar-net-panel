using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace ArNet.Agent.Inventory;

/// <summary>Basic host inventory (F2): hostname, OS, agent version, hardware summary, disks, addresses,
/// local Administrators group members (names only). No WMI/PowerShell — registry, .NET, and NetAPI.</summary>
public static class InventoryCollector
{
    public static string Hostname() => SanitizeHost(Environment.MachineName);

    internal static string SanitizeHost(string h)
    {
        var s = new string(h.Where(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '.' or '_').ToArray());
        if (s.Length == 0 || !char.IsAsciiLetterOrDigit(s[0])) s = "host-" + s;
        return s.Length > 253 ? s[..253] : s;
    }

    public static string OsVersion()
    {
        if (OperatingSystem.IsWindows())
        {
            try
            {
                using var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
                var product = k?.GetValue("ProductName") as string ?? "Windows";
                var display = k?.GetValue("DisplayVersion") as string ?? k?.GetValue("ReleaseId") as string;
                var build = k?.GetValue("CurrentBuildNumber") as string ?? Environment.OSVersion.Version.Build.ToString();
                var ubr = k?.GetValue("UBR") is int u ? "." + u : "";
                // Windows 11 still reports "Windows 10" in ProductName; build ≥ 22000 = Windows 11.
                if (product.StartsWith("Windows 10", StringComparison.Ordinal) && int.TryParse(build, out var b) && b >= 22000)
                    product = "Windows 11" + product["Windows 10".Length..];
                return $"{product}{(display != null ? " " + display : "")} (build {build}{ubr})";
            }
            catch (Exception) { }
        }
        return RuntimeInformation.OSDescription.Trim();
    }

    public static string MachineGuid()
    {
        try
        {
            if (OperatingSystem.IsWindows())
            {
                using var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography");
                if (k?.GetValue("MachineGuid") is string g) return g;
            }
            else if (File.Exists("/etc/machine-id"))
                return File.ReadAllText("/etc/machine-id").Trim();
        }
        catch (Exception) { }
        return "";
    }

    public static long UptimeSec() => Environment.TickCount64 / 1000;

    public static Dictionary<string, object?> Collect()
    {
        var d = new Dictionary<string, object?>
        {
            ["hostname"] = Hostname(),
            ["fqdn"] = Fqdn(),
            ["os_version"] = OsVersion(),
            ["os_architecture"] = RuntimeInformation.OSArchitecture.ToString(),
            ["machine_guid"] = MachineGuid(),
            ["agent_version"] = AgentInfo.Version,
            ["dotnet_runtime"] = RuntimeInformation.FrameworkDescription,
            ["cpu_count"] = Environment.ProcessorCount,
            ["memory_mb"] = GC.GetGCMemoryInfo().TotalAvailableMemoryBytes / (1024 * 1024),
            ["uptime_sec"] = UptimeSec(),
            ["timezone"] = TimeZoneInfo.Local.Id,
            ["domain"] = SafeDomain(),
            ["ipv4"] = string.Join(", ", Addresses()),
            ["disks"] = Disks(),
            ["hardware"] = HardwareCollector.Collect(),
            ["software"] = SoftwareCollector.Collect(),
            ["services_snapshot"] = ServicesCollector.Collect(),
            ["security"] = OperatingSystem.IsWindows() ? SecurityCollector.Collect() : new Dictionary<string, object?>(),
            ["local_admins"] = LocalAdminsCollector.Collect(),
            ["local_users"] = LocalUsersCollector.Collect(),
            ["logged_on"] = LoggedOnUsersCollector.Collect(),
            ["shares"] = SharesCollector.Collect(),
            ["collected_by"] = "ArNetAgent",
        };
        WindowsKeyCollector.Enrich(d);
        OfficeKeyCollector.Enrich(d);
        VendorKeyCollector.Enrich(d);
        // Startup programs + Task Scheduler items (Axence Inventory parity).
        if (OperatingSystem.IsWindows())
            d["startup_items"] = StartupItemsCollector.Collect();
        // Promote CPU name for dashboard metrics.
        if (d["hardware"] is Dictionary<string, object?> hw &&
            hw.TryGetValue("cpu", out var cpuObj) && cpuObj is Dictionary<string, object?> cpu &&
            cpu.TryGetValue("name", out var cpuName) && cpuName is string cn && cn.Length > 0)
            d["cpu_model"] = cn;
        return d;
    }

    private static string Fqdn()
    {
        try { var p = IPGlobalProperties.GetIPGlobalProperties(); return string.IsNullOrEmpty(p.DomainName) ? p.HostName : p.HostName + "." + p.DomainName; }
        catch (Exception) { return Environment.MachineName; }
    }

    private static string SafeDomain()
    {
        try { return IPGlobalProperties.GetIPGlobalProperties().DomainName; } catch (Exception) { return ""; }
    }

    private static IEnumerable<string> Addresses()
    {
        try
        {
            return NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
                .SelectMany(n => n.GetIPProperties().UnicastAddresses)
                .Where(a => a.Address.AddressFamily == AddressFamily.InterNetwork)
                .Select(a => a.Address.ToString()).Distinct().Take(16).ToList();
        }
        catch (Exception) { return Array.Empty<string>(); }
    }

    private static List<Dictionary<string, object?>> Disks()
    {
        var list = new List<Dictionary<string, object?>>();
        try
        {
            foreach (var d in DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Fixed && d.IsReady).Take(26))
                list.Add(new() { ["name"] = d.Name, ["fs"] = d.DriveFormat, ["total_gb"] = Math.Round(d.TotalSize / 1e9, 1), ["free_gb"] = Math.Round(d.AvailableFreeSpace / 1e9, 1) });
        }
        catch (Exception) { }
        return list;
    }
}
