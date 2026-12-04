using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace ArNet.Agent.Inventory;

/// <summary>
/// Lists interactive Windows sessions (who is logged on). Account names only.
/// </summary>
internal static class LoggedOnUsersCollector
{
    public static List<Dictionary<string, object?>> Collect()
    {
        if (!OperatingSystem.IsWindows()) return [];
        try { return CollectWindows(); }
        catch (Exception) { return []; }
    }

    [SupportedOSPlatform("windows")]
    private static List<Dictionary<string, object?>> CollectWindows()
    {
        var list = new List<Dictionary<string, object?>>();
        if (!WTSEnumerateSessions(IntPtr.Zero, 0, 1, out var pInfo, out var count) || pInfo == IntPtr.Zero)
            return list;
        try
        {
            var size = Marshal.SizeOf<WTS_SESSION_INFO>();
            for (var i = 0; i < count; i++)
            {
                var s = Marshal.PtrToStructure<WTS_SESSION_INFO>(pInfo + i * size);
                if (s.State is not (WTS_CONNECTSTATE_CLASS.Active or WTS_CONNECTSTATE_CLASS.Connected or WTS_CONNECTSTATE_CLASS.Disconnected))
                    continue;
                var user = QuerySessionString(s.SessionId, WTS_INFO_CLASS.WTSUserName);
                if (string.IsNullOrWhiteSpace(user)) continue;
                var domain = QuerySessionString(s.SessionId, WTS_INFO_CLASS.WTSDomainName);
                if (string.IsNullOrWhiteSpace(domain)) domain = Environment.MachineName;
                var station = QuerySessionString(s.SessionId, WTS_INFO_CLASS.WTSWinStationName);
                list.Add(new Dictionary<string, object?>
                {
                    ["account"] = domain + "\\" + user,
                    ["name"] = user,
                    ["domain"] = domain,
                    ["session_id"] = s.SessionId,
                    ["state"] = s.State.ToString(),
                    ["station"] = station,
                });
            }
        }
        finally { WTSFreeMemory(pInfo); }
        return list.Take(64).ToList();
    }

    [SupportedOSPlatform("windows")]
    private static string QuerySessionString(int sessionId, WTS_INFO_CLASS info)
    {
        if (!WTSQuerySessionInformation(IntPtr.Zero, sessionId, info, out var buf, out _) || buf == IntPtr.Zero)
            return "";
        try { return Marshal.PtrToStringUni(buf)?.Trim() ?? ""; }
        finally { WTSFreeMemory(buf); }
    }

    private enum WTS_CONNECTSTATE_CLASS
    {
        Active, Connected, ConnectQuery, Shadow, Disconnected, Idle, Listen, Reset, Down, Init
    }

    private enum WTS_INFO_CLASS
    {
        WTSUserName = 5,
        WTSWinStationName = 6,
        WTSDomainName = 7,
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WTS_SESSION_INFO
    {
        public int SessionId;
        public IntPtr pWinStationName;
        public WTS_CONNECTSTATE_CLASS State;
    }

    [DllImport("wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSEnumerateSessions(IntPtr hServer, int reserved, int version, out IntPtr ppSessionInfo, out int pCount);

    [DllImport("wtsapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool WTSQuerySessionInformation(IntPtr hServer, int sessionId, WTS_INFO_CLASS wtsInfoClass, out IntPtr ppBuffer, out int pBytesReturned);

    [DllImport("wtsapi32.dll")]
    private static extern void WTSFreeMemory(IntPtr pMemory);
}
