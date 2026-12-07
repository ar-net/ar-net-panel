using Microsoft.Win32;
using System.Runtime.InteropServices;
using System.Xml.Linq;

namespace ArNet.Agent.Inventory;

/// <summary>
/// Collects startup programs (Run/RunOnce registry keys) and enabled
/// Windows Task Scheduler tasks. Runs as part of the full inventory cycle.
/// </summary>
public static class StartupItemsCollector
{
    public static List<Dictionary<string, object?>> Collect()
    {
        var items = new List<Dictionary<string, object?>>();
        if (!OperatingSystem.IsWindows())
            return items;

        CollectRunKeys(items);
        CollectScheduledTasks(items);
        return items;
    }

    private static void CollectRunKeys(List<Dictionary<string, object?>> items)
    {
        var paths = new[]
        {
            (@"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "run", "HKLM"),
            (@"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "run_once", "HKLM"),
            (@"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "run", "HKLM (WOW64)"),
            (@"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "run", "HKCU"),
        };

        foreach (var (keyPath, kind, context) in paths)
        {
            try
            {
                var hive = context.StartsWith("HKCU") ? Registry.CurrentUser : Registry.LocalMachine;
                using var key = hive.OpenSubKey(keyPath);
                if (key == null) continue;
                foreach (var name in key.GetValueNames())
                {
                    var command = key.GetValue(name)?.ToString() ?? "";
                    items.Add(new Dictionary<string, object?>
                    {
                        ["kind"] = kind,
                        ["name"] = name,
                        ["command"] = command,
                        ["location"] = $@"{context}\{keyPath}",
                        ["user_context"] = context.StartsWith("HKCU") ? Environment.UserName : "SYSTEM",
                        ["enabled"] = true,
                    });
                }
            }
            catch (Exception) { }
        }
    }

    private static void CollectScheduledTasks(List<Dictionary<string, object?>> items)
    {
        // Use schtasks.exe /query /fo XML to list tasks without COM dependency.
        try
        {
            var psi = new System.Diagnostics.ProcessStartInfo("schtasks.exe",
                "/query /fo LIST /v")
            {
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
            };
            using var proc = System.Diagnostics.Process.Start(psi);
            if (proc == null) return;
            var output = proc.StandardOutput.ReadToEnd();
            proc.WaitForExit(15000);
            ParseSchtasksOutput(output, items);
        }
        catch (Exception) { }
    }

    private static void ParseSchtasksOutput(string output, List<Dictionary<string, object?>> items)
    {
        // Parse schtasks /fo LIST /v output — fields: "TaskName:", "Status:", "Run As User:", "Task To Run:"
        var lines = output.Split('\n');
        string? taskName = null, status = null, runAs = null, command = null;

        foreach (var rawLine in lines)
        {
            var line = rawLine.Trim();
            if (line.StartsWith("TaskName:", StringComparison.OrdinalIgnoreCase))
                taskName = line.Substring(9).Trim();
            else if (line.StartsWith("Status:", StringComparison.OrdinalIgnoreCase))
                status = line.Substring(7).Trim();
            else if (line.StartsWith("Run As User:", StringComparison.OrdinalIgnoreCase))
                runAs = line.Substring(12).Trim();
            else if (line.StartsWith("Task To Run:", StringComparison.OrdinalIgnoreCase))
                command = line.Substring(12).Trim();
            else if (string.IsNullOrWhiteSpace(line) && taskName != null)
            {
                // Flush accumulated task.
                if (command != null && !command.Equals("N/A", StringComparison.OrdinalIgnoreCase))
                {
                    items.Add(new Dictionary<string, object?>
                    {
                        ["kind"] = "task",
                        ["name"] = taskName,
                        ["command"] = command ?? "",
                        ["location"] = "Task Scheduler",
                        ["user_context"] = runAs ?? "",
                        ["enabled"] = status?.Equals("Ready", StringComparison.OrdinalIgnoreCase) == true
                                      || status?.Equals("Running", StringComparison.OrdinalIgnoreCase) == true,
                    });
                }
                taskName = null; status = null; runAs = null; command = null;
            }
        }
    }
}
