using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text.Json;

namespace ArNet.Agent.Inventory;

/// <summary>
/// Sets a local Windows account password (NetUserSetInfo). Never reads existing passwords.
/// </summary>
internal static class LocalPasswordSetter
{
    public static (bool Ok, string Message) Apply(JsonElement payload)
    {
        if (!OperatingSystem.IsWindows())
            return (false, "set_local_password is Windows-only");
        var username = payload.TryGetProperty("username", out var u) ? u.GetString() : null;
        if (string.IsNullOrWhiteSpace(username) && payload.TryGetProperty("account", out var a))
        {
            var acct = a.GetString() ?? "";
            var parts = acct.Split('\\', 2);
            username = parts.Length == 2 ? parts[1] : parts[0];
        }
        var password = payload.TryGetProperty("password", out var p) ? p.GetString() : null;
        if (string.IsNullOrWhiteSpace(username) || password is null)
            return (false, "username and password required");
        // Only local SAM accounts — reject domain-qualified names that are not this machine.
        if (username.Contains('\\'))
        {
            var parts = username.Split('\\', 2);
            if (!string.Equals(parts[0], Environment.MachineName, StringComparison.OrdinalIgnoreCase))
                return (false, "only local accounts on this host can be changed");
            username = parts[1];
        }
        try { return SetWindows(username, password); }
        catch (Exception ex) { return (false, ex.Message); }
    }

    [SupportedOSPlatform("windows")]
    private static (bool Ok, string Message) SetWindows(string username, string password)
    {
        var info = new USER_INFO_1003 { usri1003_password = password };
        var status = NetUserSetInfo(null, username, 1003, ref info, out _);
        return status switch
        {
            0 => (true, "password updated for local account " + username),
            2221 => (false, "user not found: " + username),
            2245 => (false, "password does not meet complexity policy"),
            86 => (false, "invalid password"),
            _ => (false, "NetUserSetInfo error " + status),
        };
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct USER_INFO_1003
    {
        public string usri1003_password;
    }

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int NetUserSetInfo(string? servername, string username, int level, ref USER_INFO_1003 buf, out int parmErr);
}
