using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace ArNet.Agent.Inventory;

/// <summary>
/// Lists members of the local Administrators group (account names only — never passwords).
/// Used by the panel for remote install / PsExec targeting (HOST\user or DOMAIN\user).
/// </summary>
internal static class LocalAdminsCollector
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
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        // Prefer localized Administrators alias via well-known SID, fall back to English name.
        foreach (var group in new[] { ResolveAdministratorsGroupName(), "Administrators" }.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (string.IsNullOrEmpty(group)) continue;
            var members = GetLocalGroupMembers(group);
            if (members.Count == 0) continue;
            foreach (var m in members)
            {
                var key = m.Account;
                if (!seen.Add(key)) continue;
                list.Add(new Dictionary<string, object?>
                {
                    ["account"] = m.Account,
                    ["name"] = m.Name,
                    ["domain"] = m.Domain,
                    ["sid"] = m.Sid,
                    ["type"] = m.Type,
                    ["builtin_admin"] = m.IsBuiltinAdmin,
                    ["disabled"] = m.Disabled,
                });
            }
            break;
        }
        return list.Take(64).ToList();
    }

    [SupportedOSPlatform("windows")]
    private static string ResolveAdministratorsGroupName()
    {
        try
        {
            var sid = new System.Security.Principal.SecurityIdentifier(
                System.Security.Principal.WellKnownSidType.BuiltinAdministratorsSid, null);
            return sid.Translate(typeof(System.Security.Principal.NTAccount)).ToString().Split('\\')[^1];
        }
        catch (Exception) { return "Administrators"; }
    }

    private sealed record Member(string Account, string Name, string Domain, string Sid, string Type, bool IsBuiltinAdmin, bool? Disabled);

    [SupportedOSPlatform("windows")]
    private static List<Member> GetLocalGroupMembers(string groupName)
    {
        var result = new List<Member>();
        var resume = IntPtr.Zero;
        var status = NetLocalGroupGetMembers(null, groupName, 2, out var buf, -1, out var read, out _, ref resume);
        if (status != 0 || buf == IntPtr.Zero) return result;
        try
        {
            var size = Marshal.SizeOf<LOCALGROUP_MEMBERS_INFO_2>();
            for (var i = 0; i < read; i++)
            {
                var info = Marshal.PtrToStructure<LOCALGROUP_MEMBERS_INFO_2>(buf + i * size);
                var account = info.lgrmi2_domainandname ?? "";
                if (string.IsNullOrWhiteSpace(account)) continue;
                var parts = account.Split('\\', 2);
                var domain = parts.Length == 2 ? parts[0] : Environment.MachineName;
                var name = parts.Length == 2 ? parts[1] : parts[0];
                var sid = SidToString(info.lgrmi2_sid);
                var type = info.lgrmi2_sidusage switch
                {
                    SidType.User => "user",
                    SidType.Group or SidType.WellKnownGroup or SidType.Alias => "group",
                    SidType.Domain => "domain",
                    _ => "other",
                };
                var isBuiltinAdmin = IsBuiltinAdministratorSid(sid);
                bool? disabled = null;
                if (type == "user" && string.Equals(domain, Environment.MachineName, StringComparison.OrdinalIgnoreCase))
                    disabled = IsLocalUserDisabled(name);
                result.Add(new Member(account, name, domain, sid, type, isBuiltinAdmin, disabled));
            }
        }
        finally { NetApiBufferFree(buf); }
        return result;
    }

    [SupportedOSPlatform("windows")]
    private static bool? IsLocalUserDisabled(string userName)
    {
        var status = NetUserGetInfo(null, userName, 1, out var buf);
        if (status != 0 || buf == IntPtr.Zero) return null;
        try
        {
            var info = Marshal.PtrToStructure<USER_INFO_1>(buf);
            const int UF_ACCOUNTDISABLE = 0x0002;
            return (info.usri1_flags & UF_ACCOUNTDISABLE) != 0;
        }
        finally { NetApiBufferFree(buf); }
    }

    private static bool IsBuiltinAdministratorSid(string sid)
    {
        // Local built-in Administrator ends with -500.
        return sid.EndsWith("-500", StringComparison.Ordinal) && sid.StartsWith("S-1-5-21-", StringComparison.Ordinal);
    }

    private static string SidToString(IntPtr sid)
    {
        if (sid == IntPtr.Zero) return "";
        try
        {
            return new System.Security.Principal.SecurityIdentifier(sid).Value;
        }
        catch (Exception) { return ""; }
    }

    private enum SidType
    {
        User = 1,
        Group = 2,
        Domain = 3,
        Alias = 4,
        WellKnownGroup = 5,
        DeletedAccount = 6,
        Invalid = 7,
        Unknown = 8,
        Computer = 9,
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct LOCALGROUP_MEMBERS_INFO_2
    {
        public IntPtr lgrmi2_sid;
        public SidType lgrmi2_sidusage;
        public string lgrmi2_domainandname;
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
    private static extern int NetLocalGroupGetMembers(
        string? servername, string localgroupname, int level,
        out IntPtr bufptr, int prefmaxlen, out int entriesread, out int totalentries, ref IntPtr resumehandle);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int NetUserGetInfo(string? servername, string username, int level, out IntPtr bufptr);

    [DllImport("netapi32.dll")]
    private static extern int NetApiBufferFree(IntPtr buffer);
}
