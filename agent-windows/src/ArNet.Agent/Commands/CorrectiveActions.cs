using System.Diagnostics;
using System.ServiceProcess;
using System.Text.Json;

namespace ArNet.Agent.Commands;

/// <summary>
/// Signed corrective actions from alert rules (Axence Alarmowanie light): restart a Windows service
/// or run a program. Commands arrive only via mTLS + cmdsign.
/// </summary>
internal static class CorrectiveActions
{
    public static (bool ok, string msg) RestartService(JsonElement payload)
    {
        if (!OperatingSystem.IsWindows())
            return (false, "restart_service is Windows-only");

        var name = payload.TryGetProperty("service", out var s) ? s.GetString()?.Trim() ?? "" : "";
        if (string.IsNullOrWhiteSpace(name))
            return (false, "payload.service required");

        // Never stop ourselves mid-command — use SCM recovery / separate self_update path.
        if (name.Equals("ArNetAgent", StringComparison.OrdinalIgnoreCase)
            || name.Equals("Ar-Net Agent", StringComparison.OrdinalIgnoreCase))
            return (false, "refuse restart of ArNetAgent via corrective action");

        try
        {
            using var sc = new ServiceController(name);
            if (sc.Status != ServiceControllerStatus.Stopped
                && sc.Status != ServiceControllerStatus.StopPending)
            {
                sc.Stop();
                sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(45));
            }
            sc.Start();
            sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(45));
            return (true, $"service {name} restarted");
        }
        catch (Exception ex)
        {
            return (false, "restart_service: " + ex.Message);
        }
    }

    public static (bool ok, string msg) RunCommand(JsonElement payload)
    {
        if (!OperatingSystem.IsWindows())
            return (false, "run_command is Windows-only");

        var path = payload.TryGetProperty("path", out var p) ? p.GetString()?.Trim() ?? "" : "";
        var args = payload.TryGetProperty("args", out var a) ? a.GetString() ?? "" : "";
        var timeoutSec = payload.TryGetProperty("timeout_sec", out var t) && t.TryGetInt32(out var ti)
            ? Math.Clamp(ti, 5, 600)
            : 120;

        if (string.IsNullOrWhiteSpace(path))
            return (false, "payload.path required");
        if (!File.Exists(path))
            return (false, "file not found: " + path);

        // Block obvious living-off-the-land shells unless explicitly allowed with allow_shell=true.
        var allowShell = payload.TryGetProperty("allow_shell", out var sh) && sh.ValueKind == JsonValueKind.True;
        var leaf = Path.GetFileName(path);
        if (!allowShell && IsShellBinary(leaf))
            return (false, "shell binaries require payload.allow_shell=true");

        try
        {
            using var proc = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = path,
                    Arguments = args,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                },
            };
            if (!proc.Start())
                return (false, "process failed to start");

            if (!proc.WaitForExit(timeoutSec * 1000))
            {
                try { proc.Kill(entireProcessTree: true); } catch { /* ignore */ }
                return (false, $"timeout after {timeoutSec}s");
            }

            var stdout = "";
            var stderr = "";
            try { stdout = proc.StandardOutput.ReadToEnd(); } catch { /* ignore */ }
            try { stderr = proc.StandardError.ReadToEnd(); } catch { /* ignore */ }
            var tail = (stdout + "\n" + stderr).Trim();
            if (tail.Length > 1500) tail = tail[^1500..];
            var ok = proc.ExitCode == 0;
            return (ok, $"exit={proc.ExitCode} {tail}".Trim());
        }
        catch (Exception ex)
        {
            return (false, "run_command: " + ex.Message);
        }
    }

    private static bool IsShellBinary(string leaf) =>
        leaf.Equals("cmd.exe", StringComparison.OrdinalIgnoreCase)
        || leaf.Equals("powershell.exe", StringComparison.OrdinalIgnoreCase)
        || leaf.Equals("pwsh.exe", StringComparison.OrdinalIgnoreCase)
        || leaf.Equals("wscript.exe", StringComparison.OrdinalIgnoreCase)
        || leaf.Equals("cscript.exe", StringComparison.OrdinalIgnoreCase)
        || leaf.Equals("mshta.exe", StringComparison.OrdinalIgnoreCase);
}
