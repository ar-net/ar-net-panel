using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace ArNet.Agent.Inventory;

/// <summary>
/// Enumerates local Windows user accounts (names and flags only — never passwords).
/// Mirrors Axence Inventory "Local users" for the panel Users tab.
/// </summary>
internal static class LocalUsersCollector
{
    private const int FILTER_NORMAL_ACCOUNT = 0x0002;
    private const int UF_ACCOUNTDISABLE = 0x0002;
    private const int UF_PASSWD_NOTREQD = 0x0020;
    private const int UF_DONT_EXPIRE_PASSWD = 0x10000;
    private const int UF_LOCKOUT = 0x0010;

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
        var resume = 0;
        var host = Environment.MachineName;
        while (true)
        {
            var status = NetUserEnum(null, 1, FILTER_NORMAL_ACCOUNT, out var buf, -1, out var read, out _, ref resume);
            if ((status != 0 && status != 234 /* ERROR_MORE_DATA */) || buf == IntPtr.Zero)
                break;
            try
            {
                var size = Marshal.SizeOf<USER_INFO_1>();
                for (var i = 0; i < read; i++)
                {
                    var info = Marshal.PtrToStructure<USER_INFO_1>(buf + i * size);
                    var name = info.usri1_name ?? "";
                    if (string.IsNullOrWhiteSpace(name)) continue;
                    var flags = info.usri1_flags;
                    list.Add(new Dictionary<string, object?>
                    {
                        ["account"] = host + "\\" + name,
                        ["name"] = name,
                        ["domain"] = host,
                        ["type"] = "user",
                        ["disabled"] = (flags & UF_ACCOUNTDISABLE) != 0,
                        ["locked"] = (flags & UF_LOCKOUT) != 0,
                        ["password_required"] = (flags & UF_PASSWD_NOTREQD) == 0,
                        ["password_expires"] = (flags & UF_DONT_EXPIRE_PASSWD) == 0,
                        ["comment"] = Trunc(info.usri1_comment, 120),
                    });
                }
            }
            finally { NetApiBufferFree(buf); }
            if (status != 234) break;
        }
        return list.Take(256).ToList();
    }

    private static string Trunc(string? s, int n)
    {
        if (string.IsNullOrEmpty(s)) return "";
        s = s.Trim();
        return s.Length <= n ? s : s[..n];
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct USER_INFO_1
    {
        public string usri1_name;
        public string usri1_password;
        public int usri1_password_age;
        public int usri1_priv;
        public string usri1_home_dir;
        public string usri1_comment;
        public int usri1_flags;
        public string usri1_script_path;
    }

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int NetUserEnum(string? servername, int level, int filter, out IntPtr bufptr,
        int prefmaxlen, out int entriesread, out int totalentries, ref int resumehandle);

    [DllImport("netapi32.dll")]
    private static extern int NetApiBufferFree(IntPtr buffer);
}
