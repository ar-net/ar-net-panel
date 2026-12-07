using System.Diagnostics;
using Microsoft.Win32;
using System.Runtime.Versioning;
using System.Text.Json;

namespace ArNet.Agent.Commands;

/// <summary>Collect EXE file metadata under Program Files and selected Run keys.</summary>
[SupportedOSPlatform("windows")]
public static class ExeRegistryInventory
{
    public static (bool ok, string msg, Dictionary<string, object?> details) Run(JsonElement payload)
    {
        var maxExe = 500;
        if (payload.ValueKind == JsonValueKind.Object && payload.TryGetProperty("max_exe", out var m) && m.TryGetInt32(out var mv))
            maxExe = Math.Clamp(mv, 50, 5000);

        var exes = new List<Dictionary<string, object?>>();
        var regs = new List<Dictionary<string, object?>>();
        try
        {
            foreach (var root in new[]
                     {
                         Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                         Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
                     })
            {
                if (string.IsNullOrWhiteSpace(root) || !Directory.Exists(root)) continue;
                ScanExes(root, exes, maxExe);
                if (exes.Count >= maxExe) break;
            }

            CollectRunKey(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKLM", regs);
            CollectRunKey(Registry.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "HKLM32", regs);
            try
            {
                CollectRunKey(Registry.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKCU", regs);
            }
            catch { /* service account */ }

            return (true, $"exe={exes.Count} registry={regs.Count}", new Dictionary<string, object?>
            {
                ["exe_files"] = exes,
                ["registry_entries"] = regs,
                ["exe_count"] = exes.Count,
                ["registry_count"] = regs.Count,
            });
        }
        catch (Exception ex)
        {
            return (false, ex.Message, new Dictionary<string, object?>
            {
                ["exe_files"] = exes,
                ["registry_entries"] = regs,
            });
        }
    }

    static void ScanExes(string root, List<Dictionary<string, object?>> outList, int max)
    {
        IEnumerable<string> files;
        try
        {
            files = Directory.EnumerateFiles(root, "*.exe", SearchOption.AllDirectories);
        }
        catch
        {
            return;
        }
        foreach (var path in files)
        {
            if (outList.Count >= max) return;
            try
            {
                var vi = FileVersionInfo.GetVersionInfo(path);
                long size = 0;
                try { size = new FileInfo(path).Length; } catch { /* ignore */ }
                outList.Add(new Dictionary<string, object?>
                {
                    ["path"] = path,
                    ["product_name"] = vi.ProductName ?? "",
                    ["company"] = vi.CompanyName ?? "",
                    ["file_version"] = vi.FileVersion ?? "",
                    ["product_version"] = vi.ProductVersion ?? "",
                    ["size_bytes"] = size,
                });
            }
            catch
            {
                // skip inaccessible
            }
        }
    }

    static void CollectRunKey(RegistryKey hive, string subPath, string hiveLabel, List<Dictionary<string, object?>> outList)
    {
        try
        {
            using var key = hive.OpenSubKey(subPath);
            if (key is null) return;
            foreach (var name in key.GetValueNames().Take(100))
            {
                var v = key.GetValue(name);
                outList.Add(new Dictionary<string, object?>
                {
                    ["hive"] = hiveLabel,
                    ["path"] = subPath,
                    ["name"] = name,
                    ["value_text"] = v?.ToString() ?? "",
                    ["kind"] = key.GetValueKind(name).ToString(),
                });
            }
        }
        catch { /* ignore */ }
    }
}
