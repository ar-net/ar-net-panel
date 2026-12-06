using Microsoft.Win32;

namespace ArNet.Agent.Inventory;

/// <summary>
/// Best-effort Uninstall DigitalProductID scan for known vendors (Adobe/Autodesk + ProductID).
/// Full retail keys are rarely recoverable; PartialProductKey / ProductID is the light surface.
/// </summary>
public static class VendorKeyCollector
{
    private static readonly string[] UninstallRoots =
    {
        @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    };

    private static readonly string[] VendorHints =
    {
        "adobe", "autodesk", "autocad", "photoshop", "illustrator", "premiere", "acrobat",
        "maya", "3ds max", "revit", "inventor",
    };

    public static void Enrich(Dictionary<string, object?> inventory)
    {
        if (!OperatingSystem.IsWindows()) return;
        try
        {
            var items = new List<Dictionary<string, object?>>();
            foreach (var root in UninstallRoots)
            {
                using var key = Registry.LocalMachine.OpenSubKey(root);
                if (key is null) continue;
                foreach (var subName in key.GetSubKeyNames())
                {
                    using var sub = key.OpenSubKey(subName);
                    if (sub is null) continue;
                    var display = (sub.GetValue("DisplayName") as string ?? "").Trim();
                    if (display.Length == 0) continue;
                    var blob = display.ToLowerInvariant();
                    if (!VendorHints.Any(h => blob.Contains(h))) continue;

                    var productId = (sub.GetValue("ProductID") as string ?? sub.GetValue("ProductId") as string ?? "").Trim();
                    var partial = "";
                    if (sub.GetValue("DigitalProductId") is byte[] dp && dp.Length > 0)
                        partial = DecodePartialDigitalProductId(dp);

                    if (productId.Length == 0 && partial.Length == 0) continue;
                    items.Add(new Dictionary<string, object?>
                    {
                        ["name"] = Trunc(display, 120),
                        ["product_id"] = Trunc(productId, 64),
                        ["partial_key"] = partial.Length > 0 ? "*****-*****-*****-*****-" + Trunc(partial, 5) : "",
                        ["source"] = "uninstall",
                    });
                    if (items.Count >= 20) break;
                }
                if (items.Count >= 20) break;
            }
            if (items.Count > 0)
                inventory["vendor_keys"] = items;
        }
        catch
        {
            /* best-effort */
        }
    }

    /// <summary>Classic Windows DigitalProductId partial decoder (last 5 of Product Key).</summary>
    private static string DecodePartialDigitalProductId(byte[] digitalProductId)
    {
        try
        {
            if (digitalProductId.Length < 67) return "";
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
            return new string(decoded[^5..]);
        }
        catch
        {
            return "";
        }
    }

    private static string Trunc(string s, int n) => s.Length <= n ? s : s[..n];
}
