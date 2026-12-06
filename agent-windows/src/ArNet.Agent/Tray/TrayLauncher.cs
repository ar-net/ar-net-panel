using System.Diagnostics;
using System.Runtime.Versioning;

namespace ArNet.Agent.Tray;

/// <summary>
/// Ensures <c>ArNetAgentTray.exe</c> autostarts at user logon via <c>schtasks</c>
/// and attempts to start it when the service comes up.
/// </summary>
[SupportedOSPlatform("windows")]
public static class TrayLauncher
{
    private const string TaskName = "ArNetAgentTray";

    public static void EnsureLogonTask(ILogger log)
    {
        var exe = ResolveTrayPath();
        if (exe == null) { log.LogDebug("TrayLauncher: ArNetAgentTray.exe not found"); return; }
        try
        {
            // /IT = interactive only; ONLOGON for each user session (RDP included).
            var args =
                $"/Create /F /TN \"{TaskName}\" /SC ONLOGON /RL LIMITED " +
                $"/TR \"\\\"{exe}\\\"\" /RU Users /IT";
            var code = RunSchtasks(args);
            log.LogInformation("TrayLauncher: schtasks create exit={Code} exe={Exe}", code, exe);
        }
        catch (Exception ex)
        {
            log.LogWarning(ex, "TrayLauncher: schtasks create failed");
        }
    }

    public static void TryStartInActiveSession(ILogger log)
    {
        try
        {
            if (ResolveTrayPath() == null) return;
            var code = RunSchtasks($"/Run /TN \"{TaskName}\"");
            log.LogDebug("TrayLauncher: schtasks run exit={Code}", code);
        }
        catch (Exception ex)
        {
            log.LogDebug(ex, "TrayLauncher: start in session skipped");
        }
    }

    private static int RunSchtasks(string args)
    {
        var psi = new ProcessStartInfo
        {
            FileName = "schtasks.exe",
            Arguments = args,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        using var p = Process.Start(psi);
        if (p == null) return -1;
        p.WaitForExit(20000);
        return p.ExitCode;
    }

    public static string? ResolveTrayPath()
    {
        var dir = AppContext.BaseDirectory;
        var p = Path.Combine(dir, "ArNetAgentTray.exe");
        if (File.Exists(p)) return p;
        p = Path.Combine(dir, "ArNet.AgentTray.exe");
        return File.Exists(p) ? p : null;
    }
}
