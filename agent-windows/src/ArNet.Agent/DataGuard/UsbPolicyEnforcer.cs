using Microsoft.Win32;
using Microsoft.Extensions.Logging;
using System.Runtime.Versioning;
using System.Text.Json;

namespace ArNet.Agent.DataGuard;

/// <summary>
/// Applies USB / removable-storage policy from heartbeat (DataGuard light).
/// audit = observe only; block = Deny_Write on Removable Disks class (MVP).
/// </summary>
[SupportedOSPlatform("windows")]
public static class UsbPolicyEnforcer
{
    // Removable Disks device class GUID
    private const string RemovableClass = @"{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}";
    private const string PolicyRoot = @"SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices";

    public static void Apply(JsonElement? usbPolicy, ILogger log)
    {
        if (usbPolicy is null || usbPolicy.Value.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined)
            return;
        try
        {
            var el = usbPolicy.Value;
            var mode = el.TryGetProperty("mode", out var m) ? m.GetString() ?? "audit" : "audit";
            var enabled = !el.TryGetProperty("enabled", out var en) || en.ValueKind != JsonValueKind.False;
            if (!enabled)
            {
                ClearDenyWrite();
                log.LogInformation("DataGuard USB: polityka wyłączona — usunięto Deny_Write.");
                return;
            }
            if (string.Equals(mode, "block", StringComparison.OrdinalIgnoreCase))
            {
                SetDenyWrite(true);
                log.LogInformation("DataGuard USB: tryb block — Deny_Write na removable.");
            }
            else
            {
                // audit-only: do not enforce write block
                ClearDenyWrite();
                log.LogDebug("DataGuard USB: tryb audit — bez egzekucji Deny_Write.");
            }
        }
        catch (Exception ex)
        {
            log.LogWarning(ex, "DataGuard USB: nie udało się zastosować polityki.");
        }
    }

    private static void SetDenyWrite(bool deny)
    {
        using var root = Registry.LocalMachine.CreateSubKey(PolicyRoot + @"\" + RemovableClass);
        if (root is null) return;
        root.SetValue("Deny_Write", deny ? 1 : 0, RegistryValueKind.DWord);
    }

    private static void ClearDenyWrite()
    {
        try
        {
            using var root = Registry.LocalMachine.OpenSubKey(PolicyRoot + @"\" + RemovableClass, writable: true);
            root?.DeleteValue("Deny_Write", throwOnMissingValue: false);
        }
        catch { /* ignore */ }
    }
}
