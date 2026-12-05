using Microsoft.Win32;

namespace ArNet.Agent.Inventory;

/// <summary>Installed software from uninstall registry (HKLM/HKCU, 64+32-bit views).</summary>
public static class SoftwareCollector
{
    private const int MaxApps = 800;

    public static List<Dictionary<string, object?>> Collect()
    {
        if (!OperatingSystem.IsWindows()) return new();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var list = new List<Dictionary<string, object?>>();
        void Scan(RegistryKey root, string path, string hive)
        {
            try
            {
                using var k = root.OpenSubKey(path);
                if (k is null) return;
                foreach (var name in k.GetSubKeyNames())
                {
                    if (list.Count >= MaxApps) return;
                    try
                    {
                        using var app = k.OpenSubKey(name);
                        if (app is null) continue;
                        var display = app.GetValue("DisplayName") as string;
                        if (string.IsNullOrWhiteSpace(display)) continue;
                        display = display.Trim();
                        if (app.GetValue("SystemComponent") is int sc && sc == 1) continue;
                        if (app.GetValue("ReleaseType") is string rt && rt.Contains("Update", StringComparison.OrdinalIgnoreCase)) continue;
                        var ver = (app.GetValue("DisplayVersion") as string)?.Trim() ?? "";
                        var pub = (app.GetValue("Publisher") as string)?.Trim() ?? "";
                        var key = display + "|" + ver + "|" + pub;
                        if (!seen.Add(key)) continue;
                        var installDate = FormatInstallDate(app.GetValue("InstallDate"));
                        list.Add(new Dictionary<string, object?>
                        {
                            ["name"] = Trunc(display, 200),
                            ["version"] = Trunc(ver, 80),
                            ["publisher"] = Trunc(pub, 120),
                            ["install_date"] = installDate,
                            ["hive"] = hive,
                        });
                    }
                    catch { /* ignore broken keys */ }
                }
            }
            catch { /* ignore */ }
        }

        Scan(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", "HKLM");
        Scan(Registry.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall", "HKLM32");
        try { Scan(Registry.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", "HKCU"); } catch { /* service account */ }

        list.Sort((a, b) => string.Compare(a["name"] as string, b["name"] as string, StringComparison.OrdinalIgnoreCase));
        return list;
    }

    private static string FormatInstallDate(object? v)
    {
        if (v is string s && s.Length == 8 && s.All(char.IsDigit))
            return $"{s[..4]}-{s[4..6]}-{s[6..8]}";
        return "";
    }

    private static string Trunc(string s, int n) => s.Length <= n ? s : s[..n];
}
