using Microsoft.Win32;
using Microsoft.Extensions.Logging;
using System.Management;
using System.Runtime.Versioning;
using System.Text.Json;
using ArNet.Agent.Tray;

namespace ArNet.Agent.DataGuard;

/// <summary>
/// Applies USB / removable-storage policy from heartbeat (DataGuard light).
/// audit = observe only;
/// block + empty allow_list = Deny_Write on Removable + WPD + CD/DVD;
/// block + allow_list = DeviceInstall Restrictions (DenyUnspecified + AllowDeviceIDs) so only listed HW IDs install/use; class Deny_Write cleared.
/// allow_encrypted_removable + optional encrypted_cert_thumbprints = clear Deny_Write only when trusted encrypted media is present (Wave 9).
/// block_unencrypted = Deny_Write unless an encrypted (optionally thumbprint-trusted) removable volume is present (Wave 11).
/// </summary>
[SupportedOSPlatform("windows")]
public static class UsbPolicyEnforcer
{
    private static readonly string[] StorageClasses =
    {
        "{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}", // Removable Disks
        "{eec5ad98-8080-425f-922a-dabf3de3f69a}", // WPD
        "{53f56308-b6bf-11d0-94f2-00a0c91efb8b}", // CD/DVD
    };
    private const string PolicyRoot = @"SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices";
    private const string DeviceInstallRoot = @"SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions";

    /// <summary>When true, USB/printer class inventory and file-audit should skip printers.</summary>
    public static bool ExcludePrinters { get; private set; }

    public static void Apply(JsonElement? usbPolicy, ILogger log)
    {
        if (usbPolicy is null || usbPolicy.Value.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined)
            return;
        try
        {
            var el = usbPolicy.Value;
            var mode = el.TryGetProperty("mode", out var m) ? m.GetString() ?? "audit" : "audit";
            var enabled = !el.TryGetProperty("enabled", out var en) || en.ValueKind != JsonValueKind.False;
            ExcludePrinters = el.TryGetProperty("exclude_printers", out var xp) && xp.ValueKind == JsonValueKind.True;
            var allow = ParseAllowList(el);
            var tempWide = MergeTempUnblocks(el, allow);

            if (!enabled)
            {
                ClearDenyWrite();
                ClearDeviceInstallAllow();
                log.LogInformation("DataGuard USB: polityka wyłączona — usunięto Deny_Write / DeviceInstall allow.");
                return;
            }

            if (!string.Equals(mode, "block", StringComparison.OrdinalIgnoreCase))
            {
                ClearDenyWrite();
                ClearDeviceInstallAllow();
                log.LogDebug("DataGuard USB: tryb audit — bez egzekucji Deny_Write.");
                return;
            }

            // Temporary full unblock (empty device_id): lift Deny_Write until TTL expires on panel.
            if (tempWide)
            {
                ClearDenyWrite();
                ClearDeviceInstallAllow();
                log.LogInformation("DataGuard USB: tymczasowe odblokowanie (temp_unblocks wide).");
                TrayHub.Publish("dataguard", "DataGuard: tymczasowe odblokowanie USB (TTL).");
                return;
            }

            var allowEncrypted = el.TryGetProperty("allow_encrypted_removable", out var aer)
                && aer.ValueKind == JsonValueKind.True;
            var blockUnencrypted = el.TryGetProperty("block_unencrypted", out var bu)
                && bu.ValueKind == JsonValueKind.True;
            // Org policy: trust BitLocker To Go / encrypted removable — lift class Deny_Write (best-effort).
            // block_unencrypted alone is the inverse: keep Deny_Write until encrypted media is present.
            if (allowEncrypted || blockUnencrypted)
            {
                var thumbs = ParseThumbprints(el);
                var encryptedOk = thumbs.Count > 0
                    ? TrustedEncryptedPresent(thumbs, log)
                    : (blockUnencrypted ? AnyEncryptedPresent(log) : true);
                if (!encryptedOk)
                {
                    ClearDeviceInstallAllow();
                    SetDenyWrite(true);
                    log.LogInformation(
                        "DataGuard USB: {Mode} — brak zaufanego zaszyfrowanego nośnika, Deny_Write ON (thumbs={Count}).",
                        blockUnencrypted ? "block_unencrypted" : "allow_encrypted_removable",
                        thumbs.Count);
                    TrayHub.Publish("dataguard",
                        blockUnencrypted
                            ? "DataGuard: zablokowano nieszyfrowane USB — podłącz zaszyfrowany nośnik."
                            : "DataGuard: oczekiwanie na zaufany zaszyfrowany USB (thumbprint).");
                    return;
                }

                ClearDenyWrite();
                if (allow.Count > 0)
                    ApplyDeviceInstallAllow(allow);
                else
                    ClearDeviceInstallAllow();
                log.LogInformation(
                    "DataGuard USB: encrypted USB allowed ({Mode}, thumbs={Count}).",
                    blockUnencrypted ? "block_unencrypted" : "allow_encrypted_removable",
                    thumbs.Count);
                TrayHub.Publish("dataguard", "DataGuard: dozwolone zaszyfrowane nośniki USB.");
                return;
            }

            string? dgMsg = null;
            if (el.TryGetProperty("dataguard_message", out var dm) && dm.ValueKind == JsonValueKind.String)
                dgMsg = dm.GetString();
            if (allow.Count > 0)
            {
                // Allow-list: only listed Hardware IDs may install; clear class-wide Deny_Write so allowed devices can write.
                ClearDenyWrite();
                ApplyDeviceInstallAllow(allow);
                log.LogInformation("DataGuard USB: block + allow_list ({Count} ID) — DeviceInstall DenyUnspecified + AllowDeviceIDs.", allow.Count);
                TrayHub.Publish("dataguard",
                    string.IsNullOrWhiteSpace(dgMsg)
                        ? "DataGuard: zapis na nośnikach ograniczony do listy dozwolonych urządzeń."
                        : dgMsg!);
            }
            else
            {
                ClearDeviceInstallAllow();
                SetDenyWrite(true);
                log.LogInformation("DataGuard USB: block (bez allow_list) — Deny_Write Removable/WPD/CDDVD.");
                TrayHub.Publish("dataguard",
                    string.IsNullOrWhiteSpace(dgMsg)
                        ? "DataGuard: zapis na nośnikach wymiennych zablokowany."
                        : dgMsg!);
            }
        }
        catch (Exception ex)
        {
            log.LogWarning(ex, "DataGuard USB: nie udało się zastosować polityki.");
        }
    }

    /// <summary>
    /// Merge temporary USB unblocks (Wave 3 / nVision 17.5) into the allow list.
    /// Returns true when any unblock has an empty device_id (temporary full allow).
    /// </summary>
    private static bool MergeTempUnblocks(JsonElement el, List<string> allow)
    {
        var wide = false;
        if (!el.TryGetProperty("temp_unblocks", out var tu) || tu.ValueKind != JsonValueKind.Array)
            return false;
        foreach (var item in tu.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object) continue;
            var device = item.TryGetProperty("device_id", out var d) ? d.GetString()?.Trim() : null;
            if (string.IsNullOrEmpty(device))
            {
                wide = true;
                continue;
            }
            if (!allow.Contains(device, StringComparer.OrdinalIgnoreCase))
                allow.Add(device);
        }
        return wide;
    }

    private static List<string> ParseAllowList(JsonElement el)
    {
        var list = new List<string>();
        if (!el.TryGetProperty("allow_list", out var al))
            return list;
        if (al.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in al.EnumerateArray())
            {
                var s = item.GetString()?.Trim();
                if (!string.IsNullOrEmpty(s))
                    list.Add(s);
            }
        }
        else if (al.ValueKind == JsonValueKind.String)
        {
            foreach (var part in (al.GetString() ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                if (part.Length > 0)
                    list.Add(part);
            }
        }
        return list.Distinct(StringComparer.OrdinalIgnoreCase).Take(64).ToList();
    }

    private static List<string> ParseThumbprints(JsonElement el)
    {
        var list = new List<string>();
        if (!el.TryGetProperty("encrypted_cert_thumbprints", out var tp) || tp.ValueKind != JsonValueKind.Array)
            return list;
        foreach (var item in tp.EnumerateArray())
        {
            var s = NormalizeThumb(item.GetString());
            if (!string.IsNullOrEmpty(s))
                list.Add(s);
        }
        return list.Distinct(StringComparer.OrdinalIgnoreCase).Take(64).ToList();
    }

    private static string? NormalizeThumb(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        var t = raw.Trim().ToUpperInvariant().Replace(" ", "").Replace(":", "");
        return t.Length >= 8 ? t : null;
    }

    /// <summary>
    /// Best-effort: any BitLocker-protected encryptable volume (no thumbprint gate).
    /// </summary>
    private static bool AnyEncryptedPresent(ILogger log)
    {
        try
        {
            using var searcher = new ManagementObjectSearcher(
                @"root\CIMV2\Security\MicrosoftVolumeEncryption",
                "SELECT * FROM Win32_EncryptableVolume");
            foreach (ManagementObject vol in searcher.Get())
            {
                using (vol)
                {
                    if (VolumeProtectionOn(vol))
                    {
                        log.LogInformation("DataGuard USB: protected BitLocker volume present (block_unencrypted gate).");
                        return true;
                    }
                }
            }
        }
        catch (Exception ex)
        {
            log.LogDebug(ex, "DataGuard USB: BitLocker WMI unavailable for encryption check.");
        }
        return false;
    }

    /// <summary>
    /// Best-effort: find BitLocker encryptable volumes that are protected and whose certificate
    /// key protector thumbprint intersects the org allowlist. When WMI is unavailable, returns false
    /// (strict — keep Deny_Write while thumbprints are configured).
    /// </summary>
    private static bool TrustedEncryptedPresent(List<string> allowThumbs, ILogger log)
    {
        try
        {
            using var searcher = new ManagementObjectSearcher(
                @"root\CIMV2\Security\MicrosoftVolumeEncryption",
                "SELECT * FROM Win32_EncryptableVolume");
            foreach (ManagementObject vol in searcher.Get())
            {
                using (vol)
                {
                    if (!VolumeProtectionOn(vol))
                        continue;

                    string[]? protectors = null;
                    try
                    {
                        // object[] overload (no observer) — returns ManagementBaseObject for WMI out params.
                        var kp = vol.InvokeMethod("GetKeyProtectors", new object[] { 0u /* All */ }) as ManagementBaseObject;
                        protectors = kp?["VolumeKeyProtectorID"] as string[];
                    }
                    catch
                    {
                        // Protected volume without readable protectors — with allowlist, require cert match.
                        continue;
                    }
                    if (protectors is null || protectors.Length == 0)
                        continue;

                    foreach (var pid in protectors)
                    {
                        try
                        {
                            var cert = vol.InvokeMethod("GetKeyProtectorCertificate", new object[] { pid }) as ManagementBaseObject;
                            var thumb = NormalizeThumb(cert?["CertThumbprint"] as string);
                            if (thumb is null) continue;
                            if (allowThumbs.Contains(thumb, StringComparer.OrdinalIgnoreCase))
                            {
                                log.LogInformation("DataGuard USB: matched encrypted volume cert thumbprint {Thumb}.", thumb);
                                return true;
                            }
                        }
                        catch
                        {
                            // Not a certificate protector — skip.
                        }
                    }
                }
            }
        }
        catch (Exception ex)
        {
            log.LogDebug(ex, "DataGuard USB: BitLocker WMI unavailable for cert trust check.");
        }
        return false;
    }

    private static bool VolumeProtectionOn(ManagementObject vol)
    {
        try
        {
            var prot = vol.InvokeMethod("GetProtectionStatus", null, null);
            if (prot?["ProtectionStatus"] is uint ps)
                return ps != 0;
            if (prot?["ProtectionStatus"] is int psi)
                return psi != 0;
        }
        catch
        {
            return false;
        }
        return false;
    }

    private static void ApplyDeviceInstallAllow(List<string> allow)
    {
        using var key = Registry.LocalMachine.CreateSubKey(DeviceInstallRoot);
        if (key is null) return;
        key.SetValue("DenyUnspecified", 1, RegistryValueKind.DWord);
        key.SetValue("AllowAdminInstall", 1, RegistryValueKind.DWord);
        key.SetValue("AllowDeviceIDs", allow.ToArray(), RegistryValueKind.MultiString);

        using var allowKey = Registry.LocalMachine.CreateSubKey(DeviceInstallRoot + @"\AllowDeviceIDs");
        if (allowKey is null) return;
        // GPO-style numbered values under AllowDeviceIDs subkey (some Windows builds prefer this).
        foreach (var name in allowKey.GetValueNames())
            allowKey.DeleteValue(name, throwOnMissingValue: false);
        for (var i = 0; i < allow.Count; i++)
            allowKey.SetValue(i.ToString(), allow[i], RegistryValueKind.String);
    }

    private static void ClearDeviceInstallAllow()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(DeviceInstallRoot, writable: true);
            if (key is null) return;
            key.DeleteValue("DenyUnspecified", throwOnMissingValue: false);
            key.DeleteValue("AllowAdminInstall", throwOnMissingValue: false);
            key.DeleteValue("AllowDeviceIDs", throwOnMissingValue: false);
        }
        catch { /* ignore */ }
        try
        {
            Registry.LocalMachine.DeleteSubKeyTree(DeviceInstallRoot + @"\AllowDeviceIDs", throwOnMissingSubKey: false);
        }
        catch { /* ignore */ }
    }

    private static void SetDenyWrite(bool deny)
    {
        foreach (var cls in StorageClasses)
        {
            using var root = Registry.LocalMachine.CreateSubKey(PolicyRoot + @"\" + cls);
            if (root is null) continue;
            root.SetValue("Deny_Write", deny ? 1 : 0, RegistryValueKind.DWord);
        }
    }

    private static void ClearDenyWrite()
    {
        foreach (var cls in StorageClasses)
        {
            try
            {
                using var root = Registry.LocalMachine.OpenSubKey(PolicyRoot + @"\" + cls, writable: true);
                root?.DeleteValue("Deny_Write", throwOnMissingValue: false);
            }
            catch { /* ignore */ }
        }
    }
}
