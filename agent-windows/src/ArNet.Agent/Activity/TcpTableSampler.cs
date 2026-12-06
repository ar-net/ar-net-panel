using System.Net;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace ArNet.Agent.Activity;

/// <summary>
/// Classifies established TCP remotes as LAN (RFC1918/APIPA) vs Internet via GetExtendedTcpTable
/// (Axence SmartTime bandwidth light — no full ConnTrack).
/// </summary>
[SupportedOSPlatform("windows")]
internal static class TcpTableSampler
{
    private const int AfInet = 2;
    private const int TcpTableOwnerPidConnections = 5; // TCP_TABLE_OWNER_PID_CONNECTIONS

    /// <summary>Returns (lanConnections, internetConnections) for ESTABLISHED remotes.</summary>
    public static (int Lan, int Internet) CountEstablished()
    {
        if (!OperatingSystem.IsWindows()) return (0, 0);
        var bufLen = 0;
        var ret = GetExtendedTcpTable(IntPtr.Zero, ref bufLen, true, AfInet, TcpTableOwnerPidConnections, 0);
        if (ret != 122 /* ERROR_INSUFFICIENT_BUFFER */ || bufLen <= 0) return (0, 0);

        var buf = Marshal.AllocHGlobal(bufLen);
        try
        {
            ret = GetExtendedTcpTable(buf, ref bufLen, true, AfInet, TcpTableOwnerPidConnections, 0);
            if (ret != 0) return (0, 0);

            var num = Marshal.ReadInt32(buf);
            var rowSize = Marshal.SizeOf<MibTcpRowOwnerPid>();
            var ptr = buf + 4;
            var lan = 0;
            var inet = 0;
            for (var i = 0; i < num && i < 4096; i++)
            {
                var row = Marshal.PtrToStructure<MibTcpRowOwnerPid>(ptr + i * rowSize);
                // MIB_TCP_STATE_ESTABLISHED = 5
                if (row.State != 5) continue;
                // dwRemoteAddr is network-order DWORD; on LE the low byte is the first octet.
                var b = new byte[]
                {
                    (byte)(row.RemoteAddr),
                    (byte)(row.RemoteAddr >> 8),
                    (byte)(row.RemoteAddr >> 16),
                    (byte)(row.RemoteAddr >> 24),
                };
                var remote = new IPAddress(b);
                if (IPAddress.IsLoopback(remote) || remote.Equals(IPAddress.Any)) continue;
                if (IsPrivateOrLinkLocal(b)) lan++;
                else inet++;
            }
            return (lan, inet);
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
    }

    /// <summary>LAN share of established TCP remotes (0..1). Null when no useful sample.</summary>
    public static double? LanShare()
    {
        var (lan, inet) = CountEstablished();
        var total = lan + inet;
        if (total < 2) return null;
        return (double)lan / total;
    }

    public sealed record PidShare(int Pid, string Name, int Lan, int Internet);

    /// <summary>Top processes by established TCP remotes (LAN vs Internet).</summary>
    public static IReadOnlyList<PidShare> TopByPid(int limit = 12)
    {
        if (!OperatingSystem.IsWindows()) return Array.Empty<PidShare>();
        var bufLen = 0;
        var ret = GetExtendedTcpTable(IntPtr.Zero, ref bufLen, true, AfInet, TcpTableOwnerPidConnections, 0);
        if (ret != 122 || bufLen <= 0) return Array.Empty<PidShare>();
        var buf = Marshal.AllocHGlobal(bufLen);
        try
        {
            ret = GetExtendedTcpTable(buf, ref bufLen, true, AfInet, TcpTableOwnerPidConnections, 0);
            if (ret != 0) return Array.Empty<PidShare>();
            var num = Marshal.ReadInt32(buf);
            var rowSize = Marshal.SizeOf<MibTcpRowOwnerPid>();
            var ptr = buf + 4;
            var map = new Dictionary<uint, (int Lan, int Inet)>();
            for (var i = 0; i < num && i < 4096; i++)
            {
                var row = Marshal.PtrToStructure<MibTcpRowOwnerPid>(ptr + i * rowSize);
                if (row.State != 5) continue;
                var b = new byte[]
                {
                    (byte)(row.RemoteAddr),
                    (byte)(row.RemoteAddr >> 8),
                    (byte)(row.RemoteAddr >> 16),
                    (byte)(row.RemoteAddr >> 24),
                };
                var remote = new IPAddress(b);
                if (IPAddress.IsLoopback(remote) || remote.Equals(IPAddress.Any)) continue;
                if (!map.TryGetValue(row.OwningPid, out var cur)) cur = (0, 0);
                if (IsPrivateOrLinkLocal(b)) cur.Lan++;
                else cur.Inet++;
                map[row.OwningPid] = cur;
            }
            return map
                .OrderByDescending(kv => kv.Value.Lan + kv.Value.Inet)
                .Take(limit)
                .Select(kv => new PidShare((int)kv.Key, ProcessName((int)kv.Key), kv.Value.Lan, kv.Value.Inet))
                .ToList();
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
    }

    private static string ProcessName(int pid)
    {
        try
        {
            using var p = System.Diagnostics.Process.GetProcessById(pid);
            return p.ProcessName ?? ("pid:" + pid);
        }
        catch
        {
            return "pid:" + pid;
        }
    }

    private static bool IsPrivateOrLinkLocal(byte[] b) =>
        b[0] == 10
        || (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
        || (b[0] == 192 && b[1] == 168)
        || (b[0] == 169 && b[1] == 254);

    [StructLayout(LayoutKind.Sequential)]
    private struct MibTcpRowOwnerPid
    {
        public uint State;
        public uint LocalAddr;
        public uint LocalPort;
        public uint RemoteAddr;
        public uint RemotePort;
        public uint OwningPid;
    }

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(
        IntPtr pTcpTable, ref int dwOutBufLen, bool sort, int ipVersion, int tblClass, uint reserved);
}
