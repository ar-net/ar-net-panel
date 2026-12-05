using Microsoft.Win32;
using System.Management;
using System.Text;

namespace ArNet.Agent.Inventory;

/// <summary>
/// Collects Windows Product ID and product key where the OS exposes them (Axence Inventory light).
/// Prefer SoftwareProtectionPlatform BackupProductKeyDefault / OA3; decode DigitalProductId as fallback.
/// </summary>
public static class WindowsKeyCollector
{
    public static void Enrich(Dictionary<string, object?> inventory)
    {
        if (!OperatingSystem.IsWindows()) return;
        try
        {
            using var nt = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
            var productId = (nt?.GetValue("ProductId") as string)?.Trim() ?? "";
            if (productId.Length > 0)
                inventory["windows_product_id"] = Trunc(productId, 64);

            var key = ReadBackupProductKey()
                ?? DecodeDigitalProductId(nt?.GetValue("DigitalProductId4") as byte[])
                ?? DecodeDigitalProductId(nt?.GetValue("DigitalProductId") as byte[])
                ?? ReadPartialKeyFromWmi();
            if (!string.IsNullOrWhiteSpace(key))
                inventory["windows_product_key"] = Trunc(key!, 40);
        }
        catch
        {
            /* best-effort */
        }
    }

    private static string? ReadBackupProductKey()
    {
        try
        {
            using var k = Registry.LocalMachine.OpenSubKey(
                @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SoftwareProtectionPlatform");
            var v = (k?.GetValue("BackupProductKeyDefault") as string)?.Trim();
            if (!string.IsNullOrWhiteSpace(v) && v!.Contains('-') && v.Length >= 20)
                return v;
        }
        catch { /* ignore */ }
        return null;
    }

    private static string? ReadPartialKeyFromWmi()
    {
        try
        {
            using var searcher = new ManagementObjectSearcher(
                "SELECT PartialProductKey FROM SoftwareLicensingProduct WHERE PartialProductKey IS NOT NULL AND ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f'");
            foreach (ManagementObject mo in searcher.Get())
            {
                using (mo)
                {
                    var partial = mo["PartialProductKey"]?.ToString();
                    if (!string.IsNullOrWhiteSpace(partial))
                        return "*****-*****-*****-*****-" + partial.Trim();
                }
            }
        }
        catch { /* WMI may be restricted */ }
        return null;
    }

    /// <summary>Decode classic DigitalProductId (XP–7 style) / best-effort for later layouts.</summary>
    private static string? DecodeDigitalProductId(byte[]? digitalProductId)
    {
        if (digitalProductId is null || digitalProductId.Length < 67) return null;
        try
        {
            const string digits = "BCDFGHJKMPQRTVWXY2346789";
            var hexPid = new byte[15];
            Array.Copy(digitalProductId, 52, hexPid, 0, 15);
            var decoded = new char[25];
            for (var i = 24; i >= 0; i--)
            {
                var acc = 0;
                for (var j = 14; j >= 0; j--)
                {
                    acc = (acc << 8) | hexPid[j];
                    hexPid[j] = (byte)(acc / 24);
                    acc %= 24;
                }
                decoded[i] = digits[acc];
            }
            var raw = new string(decoded);
            var sb = new StringBuilder(29);
            for (var i = 0; i < 25; i++)
            {
                if (i > 0 && i % 5 == 0) sb.Append('-');
                sb.Append(raw[i]);
            }
            return sb.ToString();
        }
        catch
        {
            return null;
        }
    }

    private static string Trunc(string s, int n) => s.Length <= n ? s : s[..n];
}
