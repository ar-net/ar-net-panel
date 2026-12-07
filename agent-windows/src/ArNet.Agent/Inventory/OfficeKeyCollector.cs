using System.Management;

namespace ArNet.Agent.Inventory;

/// <summary>
/// Collects Microsoft Office / M365 partial product keys via SoftwareLicensingProduct (Ar-Net Inventory light).
/// Full retail keys are rarely exposed after activation; PartialProductKey (last 5) is the supported surface.
/// </summary>
public static class OfficeKeyCollector
{
    public static void Enrich(Dictionary<string, object?> inventory)
    {
        if (!OperatingSystem.IsWindows()) return;
        try
        {
            var items = new List<Dictionary<string, object?>>();
            using var searcher = new ManagementObjectSearcher(
                "SELECT Name, Description, PartialProductKey, LicenseStatus FROM SoftwareLicensingProduct " +
                "WHERE PartialProductKey IS NOT NULL");
            foreach (ManagementObject mo in searcher.Get())
            {
                using (mo)
                {
                    var name = (mo["Name"]?.ToString() ?? "").Trim();
                    var desc = (mo["Description"]?.ToString() ?? "").Trim();
                    var blob = (name + " " + desc).ToLowerInvariant();
                    if (!blob.Contains("office") && !blob.Contains("microsoft 365") && !blob.Contains("project") && !blob.Contains("visio"))
                        continue;

                    var partial = (mo["PartialProductKey"]?.ToString() ?? "").Trim();
                    if (partial.Length == 0) continue;

                    var status = mo["LicenseStatus"] is null ? -1 : Convert.ToInt32(mo["LicenseStatus"]);
                    items.Add(new Dictionary<string, object?>
                    {
                        ["name"] = Trunc(string.IsNullOrWhiteSpace(name) ? desc : name, 120),
                        ["partial_key"] = "*****-*****-*****-*****-" + Trunc(partial, 5),
                        ["license_status"] = status,
                        ["licensed"] = status == 1,
                    });
                    if (items.Count >= 12) break;
                }
            }

            if (items.Count > 0)
                inventory["office_keys"] = items;
        }
        catch
        {
            /* best-effort */
        }
    }

    private static string Trunc(string s, int n) => s.Length <= n ? s : s[..n];
}
