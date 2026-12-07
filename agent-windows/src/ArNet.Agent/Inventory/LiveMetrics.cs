using System.Management;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace ArNet.Agent.Inventory;

/// <summary>Light host load sample for heartbeat (Ar-Net WMI counters light).</summary>
public static class LiveMetrics
{
    private static long _prevNetBytes;
    private static DateTimeOffset _prevNetAt = DateTimeOffset.MinValue;

    public static (double? CpuPct, double? MemPct, double? DiskPct, double? NetBps) Sample()
    {
        double? cpu = null, mem = null, disk = null, net = null;
        try { cpu = SampleCpu(); } catch { /* ignore */ }
        try { mem = SampleMem(); } catch { /* ignore */ }
        try { disk = SampleDisk(); } catch { /* ignore */ }
        try { net = SampleNetBps(); } catch { /* ignore */ }
        return (cpu, mem, disk, net);
    }

    private static double? SampleNetBps()
    {
        long total = 0;
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up) continue;
            if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel) continue;
            var s = nic.GetIPStatistics();
            total += s.BytesSent + s.BytesReceived;
        }
        var now = DateTimeOffset.UtcNow;
        double? bps = null;
        if (_prevNetAt > DateTimeOffset.MinValue)
        {
            var dt = (now - _prevNetAt).TotalSeconds;
            if (dt >= 1 && total >= _prevNetBytes)
                bps = Math.Round((total - _prevNetBytes) / dt, 0);
        }
        _prevNetBytes = total;
        _prevNetAt = now;
        return bps;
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
