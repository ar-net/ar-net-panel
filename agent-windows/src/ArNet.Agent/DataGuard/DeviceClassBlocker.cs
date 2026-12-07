using Microsoft.Win32;
using System.Runtime.InteropServices;
using System.Text.Json;

namespace ArNet.Agent.DataGuard;

/// <summary>
/// Applies extended DataGuard device-class block flags and ACL deny_write from panel policy.
/// Uses registry DeviceInstall\Restrictions and RemovableStorageDevices Deny_Write.
/// Requires LocalSystem privileges to write HKLM policy keys.
/// </summary>
internal static class DeviceClassBlocker
{
    // Device setup class GUIDs for common block targets.
    private static readonly Dictionary<string, string> DeviceClassGuids = new(StringComparer.OrdinalIgnoreCase)
    {
        ["bluetooth"] = "{e0cbf06c-cd8b-4647-bb8a-263b43f0f974}", // Bluetooth Radios
        ["serial"] = "{4d36e978-e325-11ce-bfc1-08002be10318}", // COM Ports
        ["irda"] = "{6bdd1fc5-810f-11d0-bec7-08002be2092f}", // IrDA ports
        ["1394"] = "{6bdd1fc6-810f-11d0-bec7-08002be2092f}", // IEEE 1394
        ["imaging"] = "{6bdd1fc6-810f-11d0-bec7-08002be2092f}", // Imaging (cameras/scanners) — same class family as 1394 hosts on some builds
        ["wpd"] = "{eec5ad98-8080-425f-922a-dabf3de3f69a}", // WPD
        ["cd_dvd"] = "{4d36e965-e325-11ce-bfc1-08002be10318}", // CD/DVD drives
    };

    private static readonly string[] RemovableDenyGuids =
    {
        "{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}", // Removable Disks
        "{eec5ad98-8080-425f-922a-dabf3de3f69a}", // WPD
        "{53f56308-b6bf-11d0-94f2-00a0c91efb8b}", // CD/DVD
    };

    private const string DeniedClassesKey =
        @"SYSTEM\CurrentControlSet\Control\DeviceInstall\Restrictions\DenyDeviceClasses";

    private const string RemovablePolicyRoot =
        @"SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices";

    public static (bool ok, string msg) Apply(JsonElement payload)
    {
        if (!OperatingSystem.IsWindows())
            return (false, "apply_dataguard_acls is Windows-only");
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            return (false, "Windows only");

        var blocked = new List<string>();
        var unblocked = new List<string>();

        foreach (var (flag, guid) in DeviceClassGuids)
        {
            bool shouldBlock = false;
            var key = "block_" + flag;
            if (payload.TryGetProperty(key, out var v) && v.ValueKind is JsonValueKind.True or JsonValueKind.False)
                shouldBlock = v.GetBoolean();
            else if (payload.TryGetProperty(key.Replace("cd_dvd", "cd"), out var v2) && v2.ValueKind is JsonValueKind.True or JsonValueKind.False)
                shouldBlock = v2.GetBoolean();

            if (shouldBlock)
            {
                SetDeviceClassBlock(guid, true);
                blocked.Add(flag);
            }
            else
            {
                SetDeviceClassBlock(guid, false);
                unblocked.Add(flag);
            }
        }

        var denyWrite = ResolveDenyWriteRemovable(payload);
        ApplyRemovableDenyWrite(denyWrite);
        ApplyPathFilters(payload);

        var msg = $"blocked={string.Join(",", blocked)}; unblocked={string.Join(",", unblocked)}; deny_write_removable={denyWrite}; path_filters={UsbFileAuditor.PathPrefixes.Length}/{UsbFileAuditor.DenyPathPrefixes.Length}";
        return (true, msg);
    }

    private static void ApplyPathFilters(JsonElement payload)
    {
        var prefixes = new List<string>();
        var denies = new List<string>();
        if (payload.TryGetProperty("path_prefixes", out var pp) && pp.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in pp.EnumerateArray())
            {
                var s = item.GetString()?.Trim();
                if (!string.IsNullOrEmpty(s)) prefixes.Add(s);
            }
        }
        if (payload.TryGetProperty("path_prefix", out var one) && one.ValueKind == JsonValueKind.String)
        {
            var s = one.GetString()?.Trim();
            if (!string.IsNullOrEmpty(s)) prefixes.Add(s);
        }
        if (payload.TryGetProperty("deny_paths", out var dp) && dp.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in dp.EnumerateArray())
            {
                var s = item.GetString()?.Trim();
                if (!string.IsNullOrEmpty(s)) denies.Add(s);
            }
        }
        if (payload.TryGetProperty("acls", out var acls) && acls.ValueKind == JsonValueKind.Array)
        {
            foreach (var a in acls.EnumerateArray())
            {
                if (a.TryGetProperty("path_prefix", out var ap) && ap.ValueKind == JsonValueKind.String)
                {
                    var s = ap.GetString()?.Trim();
                    if (!string.IsNullOrEmpty(s)) prefixes.Add(s);
                }
                if (a.TryGetProperty("deny_paths", out var ad) && ad.ValueKind == JsonValueKind.Array)
                {
                    foreach (var item in ad.EnumerateArray())
                    {
                        var s = item.GetString()?.Trim();
                        if (!string.IsNullOrEmpty(s)) denies.Add(s);
                    }
                }
            }
        }
        UsbFileAuditor.ConfigurePathFilters(prefixes, denies);
    }

    private static bool ResolveDenyWriteRemovable(JsonElement payload)
    {
        if (payload.TryGetProperty("deny_write_removable", out var d) && d.ValueKind is JsonValueKind.True or JsonValueKind.False)
            return d.GetBoolean();

        if (!payload.TryGetProperty("acls", out var acls) || acls.ValueKind != JsonValueKind.Array)
            return false;

        foreach (var a in acls.EnumerateArray())
        {
            var scope = a.TryGetProperty("scope", out var sc) ? (sc.GetString() ?? "") : "";
            if (scope is not ("" or "removable" or "all" or "*" or "usb" or "wpd"))
                continue;
            var canWrite = true;
            if (a.TryGetProperty("can_write", out var cw) && cw.ValueKind is JsonValueKind.True or JsonValueKind.False)
                canWrite = cw.GetBoolean();
            if (!canWrite)
                return true;
        }
        return false;
    }

    private static void ApplyRemovableDenyWrite(bool deny)
    {
        foreach (var guid in RemovableDenyGuids)
        {
            try
            {
                using var key = Registry.LocalMachine.CreateSubKey(RemovablePolicyRoot + @"\" + guid, writable: true);
                if (key == null) continue;
                if (deny)
                    key.SetValue("Deny_Write", 1, RegistryValueKind.DWord);
                else
                    key.DeleteValue("Deny_Write", throwOnMissingValue: false);
            }
            catch (Exception ex)
            {
                System.Console.Error.WriteLine($"DeviceClassBlocker Deny_Write: {ex.Message}");
            }
        }
    }

    private static void SetDeviceClassBlock(string classGuid, bool block)
    {
        try
        {
            using var key = Registry.LocalMachine.CreateSubKey(DeniedClassesKey, writable: true);
            if (key == null) return;

            var values = key.GetValueNames();
            bool alreadyPresent = values.Any(v => string.Equals(key.GetValue(v)?.ToString(), classGuid, StringComparison.OrdinalIgnoreCase));

            if (block && !alreadyPresent)
            {
                int idx = 0;
                while (key.GetValue(idx.ToString()) != null) idx++;
                key.SetValue(idx.ToString(), classGuid, RegistryValueKind.String);
            }
            else if (!block && alreadyPresent)
            {
                foreach (var name in values)
                {
                    if (string.Equals(key.GetValue(name)?.ToString(), classGuid, StringComparison.OrdinalIgnoreCase))
                        key.DeleteValue(name, throwOnMissingValue: false);
                }
            }
        }
        catch (Exception ex)
        {
            System.Console.Error.WriteLine($"DeviceClassBlocker: {ex.Message}");
        }
    }
}
