using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security.Principal;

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
            // English "Users" and raw SID "*S-1-5-32-545" both fail account mapping on
            // localized Windows (e.g. PL "Użytkownicy") — resolve the Builtin Users name.
            var ru = ResolveBuiltinUsersAccount();
            var args =
                $"/Create /F /TN \"{TaskName}\" /SC ONLOGON /RL LIMITED " +
                $"/TR \"\\\"{exe}\\\"\" /RU \"{ru}\" /IT";
            var code = RunSchtasks(args);
            if (code != 0)
            {
                // Fallback: PowerShell Register-ScheduledTask accepts GroupId SID reliably.
                code = RegisterViaPowerShell(exe, log);
            }
            log.LogInformation("TrayLauncher: ensure task exit={Code} ru={Ru} exe={Exe}", code, ru, exe);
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
            // Avoid stacking icons when the service restarts while a tray is already visible.
            if (Process.GetProcessesByName("ArNetAgentTray").Length > 0)
            {
                log.LogDebug("TrayLauncher: ArNetAgentTray already running — skip schtasks /Run");
                return;
            }
            var code = RunSchtasks($"/Run /TN \"{TaskName}\"");
            log.LogDebug("TrayLauncher: schtasks run exit={Code}", code);
        }
        catch (Exception ex)
        {
            log.LogDebug(ex, "TrayLauncher: start in session skipped");
        }
    }

    private static string ResolveBuiltinUsersAccount()
    {
        try
        {
            var sid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
            var account = (NTAccount)sid.Translate(typeof(NTAccount));
            // e.g. "BUILTIN\Users" or "BUILTIN\Użytkownicy"
            return account.Value;
        }
        catch
        {
            return "Users";
        }
    }

    private static int RegisterViaPowerShell(string exe, ILogger log)
    {
        try
        {
            // GroupId SID works across locales (schtasks /RU Users|*SID often fails on PL Windows).
            var script =
                "$ProgressPreference='SilentlyContinue'; " +
                $"$exe = '{exe.Replace("'", "''")}'; " +
                "Unregister-ScheduledTask -TaskName 'ArNetAgentTray' -Confirm:$false -ErrorAction SilentlyContinue; " +
                "$action = New-ScheduledTaskAction -Execute $exe; " +
                "$trigger = New-ScheduledTaskTrigger -AtLogOn; " +
                "$principal = New-ScheduledTaskPrincipal -GroupId 'S-1-5-32-545' -RunLevel Limited; " +
                "$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable; " +
                "Register-ScheduledTask -TaskName 'ArNetAgentTray' -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null";
            var encoded = Convert.ToBase64String(System.Text.Encoding.Unicode.GetBytes(script));
            var psi = new ProcessStartInfo
            {
                FileName = "powershell.exe",
                Arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand " + encoded,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            using var p = Process.Start(psi);
            if (p == null) return -1;
            p.WaitForExit(60_000);
            log.LogInformation("TrayLauncher: PowerShell Register-ScheduledTask exit={Code}", p.ExitCode);
            return p.ExitCode;
        }
        catch (Exception ex)
        {
            log.LogWarning(ex, "TrayLauncher: PowerShell register failed");
            return -1;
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
