using Microsoft.Win32;
using System.Runtime.InteropServices;
using System.Text.Json;

namespace ArNet.Agent.DataGuard;

/// <summary>
/// Applies extended DataGuard device-class block flags from panel policy.
/// Uses registry DeviceInstall\Restrictions keys to block Bluetooth, COM serial,
/// IrDA, IEEE 1394, imaging (cameras/scanners), WPD, and CD/DVD devices.
/// Requires LocalSystem privileges to write HKLM policy keys.
/// </summary>
internal static class DeviceClassBlocker
{
    // Device setup class GUIDs for common block targets.
    private static readonly Dictionary<string, string> DeviceClassGuids = new(StringComparer.OrdinalIgnoreCase)
    {
        ["bluetooth"]  = "{e0cbf06c-cd8b-4647-bb8a-263b43f0f974}", // Bluetooth Radios
        ["serial"]     = "{4d36e978-e325-11ce-bfc1-08002be10318}", // COM Ports
        ["irda"]       = "{6bdd1fc5-810f-11d0-bec7-08002be2092f}", // IrDA ports
        ["1394"]       = "{6bdd1fc6-810f-11d0-bec7-08002be2092f}", // IEEE 1394
        ["imaging"]    = "{6bdd1fc6-810f-11d0-bec7-08002be2092f}", // also covers WIA scanners/cameras
        ["wpd"]        = "{eec5ad98-8080-425f-922a-dabf3de3f69a}", // WPD (Windows Portable Devices)
        ["cd_dvd"]     = "{4d36e965-e325-11ce-bfc1-08002be10318}", // CD/DVD drives
    };

    private const string DeniedClassesKey =
        @"SYSTEM\CurrentControlSet\Control\DeviceInstall\Restrictions\DenyDeviceClasses";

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
            if (payload.TryGetProperty("block_" + flag.Replace(" ", "_"), out var v))
                shouldBlock = v.GetBoolean();
            else if (payload.TryGetProperty("block_" + flag, out var v2))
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

        var msg = $"blocked={string.Join(",", blocked)}; unblocked={string.Join(",", unblocked)}";
        return (true, msg);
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
                // Find next free numeric name.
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
