using System.Diagnostics;
using System.Runtime.Versioning;

namespace ArNet.Agent.Security;

/// <summary>
/// Axence-like light agent protection:
/// - automatic start
/// - service failure recovery (restart)
/// - failure flag so failed starts still recover
/// - service DACL: SYSTEM/Administrators full; Interactive query+start only (no stop/delete)
/// - install directory ACL: SYSTEM/Administrators full; Users RX (blocks casual uninstall)
/// Does not block legitimate uninstall by an administrator with full SYSTEM rights.
/// </summary>
[SupportedOSPlatform("windows")]
public static class AgentProtect
{
    /// <summary>
    /// SY/BA: full service control including stop/delete/change.
    /// IU: query + start (no stop / pause / delete / change config).
    /// SU: query only.
    /// </summary>
    private const string ServiceSddl =
        "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)" +
        "(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)" +
        "(A;;CCLCSWRPLOCRRC;;;IU)" +
        "(A;;CCLCSWLOCRRC;;;SU)";

    public static void ApplyServiceRecovery(ILogger log)
    {
        if (!OperatingSystem.IsWindows()) return;
        try
        {
            RunSc($"config {AgentInfo.ServiceName} start= auto", log);
            // Restart after 60s / 120s / 300s; reset fail count after 1 day.
            RunSc($"failure {AgentInfo.ServiceName} reset= 86400 actions= restart/60000/restart/120000/restart/300000", log);
            RunSc($"failureflag {AgentInfo.ServiceName} 1", log);
            ApplyServiceAcl(log);
            HardenInstallDirectory(log);
            log.LogInformation("AgentProtect: auto-start + recovery + ACL configured for {Service}", AgentInfo.ServiceName);
        }
        catch (Exception ex)
        {
            log.LogDebug(ex, "AgentProtect: could not harden service");
        }
    }

    private static void ApplyServiceAcl(ILogger log)
    {
        // sc.exe sdset <service> <SDDL> — do not quote SDDL (breaks parsing).
        RunSc($"sdset {AgentInfo.ServiceName} {ServiceSddl}", log);
    }

    private static void HardenInstallDirectory(ILogger log)
    {
        try
        {
            var dir = AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            if (string.IsNullOrWhiteSpace(dir) || !Directory.Exists(dir))
                return;

            // Only harden under Program Files / typical install roots — avoid locking developer checkout paths.
            var lower = dir.Replace('/', '\\').ToLowerInvariant();
            if (!lower.Contains(@"\program files") && !lower.Contains(@"\arnet\"))
            {
                log.LogDebug("AgentProtect: skip install ACL outside Program Files ({Dir})", dir);
                return;
            }

            // Keep inheritance; only add RX for Users. Stripping inheritance previously left
            // Program Files so tight that OTA helpers could not refresh update-publisher.pem
            // and ApplyUpdate could strand the service Stopped.
            RunTool("icacls.exe", $"\"{dir}\" /grant:r \"NT AUTHORITY\\SYSTEM:(OI)(CI)F\" \"BUILTIN\\Administrators:(OI)(CI)F\" \"BUILTIN\\Users:(OI)(CI)RX\"", log);
            log.LogDebug("AgentProtect: hardened install directory ACL at {Dir}", dir);
        }
        catch (Exception ex)
        {
            log.LogDebug(ex, "AgentProtect: install directory ACL failed");
        }
    }

    private static void RunSc(string args, ILogger log) => RunTool("sc.exe", args, log);

    private static void RunTool(string fileName, string args, ILogger log)
    {
        using var p = Process.Start(new ProcessStartInfo
        {
            FileName = fileName,
            Arguments = args,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        });
        if (p is null) return;
        p.WaitForExit(15_000);
        if (p.ExitCode != 0)
            log.LogDebug("AgentProtect: {Tool} {Args} exit={Code}", fileName, args, p.ExitCode);
    }
}
