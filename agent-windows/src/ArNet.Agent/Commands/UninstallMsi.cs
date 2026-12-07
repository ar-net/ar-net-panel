using System.Diagnostics;
using System.Text.Json;

namespace ArNet.Agent.Commands;

/// <summary>
/// uninstall_msi command: runs msiexec /x for the given product code or MSI path.
/// Requires payload.product_code (GUID) or payload.msi_path.
/// Optional payload.quiet=true (default true) passes /qn.
/// </summary>
internal static class UninstallMsi
{
    public static (bool ok, string msg) Run(JsonElement payload)
    {
        if (!OperatingSystem.IsWindows())
            return (false, "uninstall_msi is Windows-only");

        string? target = null;
        bool quiet = true;
        int timeoutSec = 300;

        if (payload.TryGetProperty("product_code", out var pc))
            target = pc.GetString()?.Trim();
        if (target == null && payload.TryGetProperty("msi_path", out var mp))
            target = mp.GetString()?.Trim();
        if (payload.TryGetProperty("quiet", out var q) && q.ValueKind == JsonValueKind.False)
            quiet = false;
        if (payload.TryGetProperty("timeout_sec", out var ts) && ts.TryGetInt32(out var tsv))
            timeoutSec = Math.Clamp(tsv, 30, 3600);

        if (string.IsNullOrEmpty(target))
            return (false, "payload.product_code or payload.msi_path required");

        // Refuse to uninstall the agent itself.
        if (target.Contains("ArNetAgent", StringComparison.OrdinalIgnoreCase)
            || target.Contains("Ar-Net Agent", StringComparison.OrdinalIgnoreCase))
            return (false, "refuse to uninstall ArNetAgent via command");

        var args = target.StartsWith("{", StringComparison.Ordinal)
            ? $"/x {target}"
            : $"/x \"{target}\"";
        if (quiet) args += " /qn REBOOT=ReallySuppress";

        try
        {
            using var proc = new Process
            {
                StartInfo = new ProcessStartInfo("msiexec.exe", args)
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                },
            };
            proc.Start();
            if (!proc.WaitForExit(timeoutSec * 1000))
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
                return (false, $"msiexec timeout after {timeoutSec}s");
            }
            var ok = proc.ExitCode == 0 || proc.ExitCode == 3010; // 3010 = reboot required
            return (ok, $"msiexec exit={proc.ExitCode} target={target}");
        }
        catch (Exception ex)
        {
            return (false, "uninstall_msi: " + ex.Message);
        }
    }
}
