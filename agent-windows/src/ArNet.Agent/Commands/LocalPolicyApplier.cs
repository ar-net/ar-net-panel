using System.Diagnostics;
using System.Text.Json;
using ArNet.Agent.DataGuard;
using Microsoft.Win32;

namespace ArNet.Agent.Commands;

/// <summary>
/// apply_local_policy: writes Ar-Net LGPO-style settings to HKLM/HKCU policy registry keys on the endpoint.
/// Does not contact or modify a domain controller — local machine policy hive only.
/// </summary>
internal static class LocalPolicyApplier
{
    private const string InternetSettingsPolicy =
        @"SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings";

    public static (bool ok, string msg, Dictionary<string, object?>? details) Apply(JsonElement payload)
    {
        if (!OperatingSystem.IsWindows())
            return (false, "apply_local_policy is Windows-only", null);

        var applied = new List<string>();

        if (payload.TryGetProperty("proxy_auto_config_url", out var pac))
        {
            var url = pac.GetString()?.Trim();
            if (url != null)
            {
                if (string.IsNullOrEmpty(url))
                    ClearProxyPac();
                else
                    SetProxyPac(url);
                applied.Add("proxy_auto_config_url");
            }
        }

        if (payload.TryGetProperty("deny_write_removable", out var dwr)
            && dwr.ValueKind is JsonValueKind.True or JsonValueKind.False)
        {
            var stub = JsonSerializer.SerializeToElement(new { deny_write_removable = dwr.GetBoolean() });
            DeviceClassBlocker.Apply(stub);
            applied.Add($"deny_write_removable={dwr.GetBoolean()}");
        }

        // Optional USB class blocks (same flags as apply_dataguard_acls).
        if (HasDeviceClassFlags(payload))
        {
            var (dgOk, dgMsg) = DeviceClassBlocker.Apply(payload);
            applied.Add("device_classes:" + dgMsg);
            if (!dgOk)
                return (false, dgMsg, new Dictionary<string, object?> { ["applied"] = applied });
        }

        if (payload.TryGetProperty("registry", out var reg) && reg.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in reg.EnumerateArray())
                ApplyRegistryEntry(item, applied);
        }

        var runGpupdate = !payload.TryGetProperty("gpupdate", out var gpu) || gpu.ValueKind != JsonValueKind.False;
        string? gpMsg = null;
        if (runGpupdate)
            gpMsg = RunGpupdate();

        var msg = "local policy applied: " + string.Join("; ", applied);
        if (!string.IsNullOrEmpty(gpMsg))
            msg += "; " + gpMsg;

        return (true, msg, new Dictionary<string, object?>
        {
            ["applied"] = applied,
            ["gpupdate"] = gpMsg,
        });
    }

    private static bool HasDeviceClassFlags(JsonElement payload)
    {
        foreach (var prop in payload.EnumerateObject())
        {
            if (prop.Name.StartsWith("block_", StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return payload.TryGetProperty("acls", out _);
    }

    private static void SetProxyPac(string autoConfigUrl)
    {
        using var key = Registry.LocalMachine.CreateSubKey(InternetSettingsPolicy, writable: true);
        key?.SetValue("AutoConfigURL", autoConfigUrl, RegistryValueKind.String);
        key?.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
    }

    private static void ClearProxyPac()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(InternetSettingsPolicy, writable: true);
            key?.DeleteValue("AutoConfigURL", throwOnMissingValue: false);
        }
        catch { /* ignore */ }
    }

    private static void ApplyRegistryEntry(JsonElement item, List<string> applied)
    {
        var hive = item.TryGetProperty("hive", out var h) ? (h.GetString() ?? "HKLM").ToUpperInvariant() : "HKLM";
        var path = item.TryGetProperty("path", out var p) ? p.GetString() : null;
        var name = item.TryGetProperty("name", out var n) ? n.GetString() : null;
        if (string.IsNullOrWhiteSpace(path) || string.IsNullOrWhiteSpace(name))
            return;

        var root = hive switch
        {
            "HKCU" => Registry.CurrentUser,
            "HKLM" => Registry.LocalMachine,
            _ => Registry.LocalMachine,
        };

        var delete = item.TryGetProperty("delete", out var del) && del.ValueKind == JsonValueKind.True;
        try
        {
            using var key = root.CreateSubKey(path!, writable: true);
            if (key == null) return;
            if (delete)
            {
                key.DeleteValue(name!, throwOnMissingValue: false);
                applied.Add($"del {hive}\\{path}\\{name}");
                return;
            }

            var type = item.TryGetProperty("type", out var t) ? (t.GetString() ?? "string").ToLowerInvariant() : "string";
            if (item.TryGetProperty("value", out var v))
            {
                switch (type)
                {
                    case "dword":
                        key.SetValue(name!, v.ValueKind == JsonValueKind.Number ? v.GetInt32() : int.Parse(v.GetString() ?? "0"), RegistryValueKind.DWord);
                        break;
                    case "qword":
                        key.SetValue(name!, v.ValueKind == JsonValueKind.Number ? v.GetInt64() : long.Parse(v.GetString() ?? "0"), RegistryValueKind.QWord);
                        break;
                    default:
                        key.SetValue(name!, v.GetString() ?? v.ToString(), RegistryValueKind.String);
                        break;
                }
                applied.Add($"set {hive}\\{path}\\{name}");
            }
        }
        catch (Exception ex)
        {
            applied.Add($"err {hive}\\{path}\\{name}: {ex.Message}");
        }
    }

    private static string? RunGpupdate()
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "gpupdate.exe",
                Arguments = "/force",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            using var proc = Process.Start(psi);
            if (proc == null) return "gpupdate: start failed";
            proc.WaitForExit(120_000);
            return $"gpupdate exit={proc.ExitCode}";
        }
        catch (Exception ex)
        {
            return "gpupdate: " + ex.Message;
        }
    }
}