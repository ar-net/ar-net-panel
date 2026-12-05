using System.Management;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace ArNet.Agent.Inventory;

/// <summary>Light host load sample for heartbeat (Axence WMI counters light).</summary>
public static class LiveMetrics
{
    public static (double? CpuPct, double? MemPct, double? DiskPct) Sample()
    {
        double? cpu = null, mem = null, disk = null;
        try { cpu = SampleCpu(); } catch { /* ignore */ }
        try { mem = SampleMem(); } catch { /* ignore */ }
        try { disk = SampleDisk(); } catch { /* ignore */ }
        return (cpu, mem, disk);
    }

    [SupportedOSPlatform("windows")]
    private static double? SampleCpu()
    {
        if (!OperatingSystem.IsWindows()) return null;
        using var searcher = new ManagementObjectSearcher("SELECT LoadPercentage FROM Win32_Processor");
        double sum = 0;
        var n = 0;
        foreach (ManagementObject mo in searcher.Get())
        {
            using (mo)
            {
                if (mo["LoadPercentage"] is null) continue;
                sum += Convert.ToDouble(mo["LoadPercentage"]);
                n++;
            }
        }
        if (n == 0) return null;
        return Math.Round(Math.Clamp(sum / n, 0, 100), 1);
    }

    private static double? SampleMem()
    {
        if (OperatingSystem.IsWindows())
        {
            var ms = new MEMORYSTATUSEX { dwLength = (uint)Marshal.SizeOf<MEMORYSTATUSEX>() };
            if (!GlobalMemoryStatusEx(ref ms) || ms.ullTotalPhys == 0) return null;
            var used = 1.0 - (double)ms.ullAvailPhys / ms.ullTotalPhys;
            return Math.Round(Math.Clamp(used * 100.0, 0, 100), 1);
        }
        try
        {
            var info = GC.GetGCMemoryInfo();
            if (info.TotalAvailableMemoryBytes <= 0) return null;
            var used = 1.0 - (double)info.TotalAvailableMemoryBytes / (info.TotalAvailableMemoryBytes + info.MemoryLoadBytes);
            return Math.Round(Math.Clamp(used * 100.0, 0, 100), 1);
        }
        catch { return null; }
    }

    private static double? SampleDisk()
    {
        try
        {
            long total = 0, free = 0;
            foreach (var d in DriveInfo.GetDrives())
            {
                if (!d.IsReady || d.DriveType != DriveType.Fixed) continue;
                total += d.TotalSize;
                free += d.TotalFreeSpace;
            }
            if (total <= 0) return null;
            var used = 1.0 - (double)free / total;
            return Math.Round(Math.Clamp(used * 100.0, 0, 100), 1);
        }
        catch { return null; }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Auto)]
    private struct MEMORYSTATUSEX
    {
        public uint dwLength;
        public uint dwMemoryLoad;
        public ulong ullTotalPhys;
        public ulong ullAvailPhys;
        public ulong ullTotalPageFile;
        public ulong ullAvailPageFile;
        public ulong ullTotalVirtual;
        public ulong ullAvailVirtual;
        public ulong ullAvailExtendedVirtual;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Auto, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GlobalMemoryStatusEx(ref MEMORYSTATUSEX lpBuffer);
}
