using System.Diagnostics;
using System.Runtime.Versioning;

namespace ArNet.Agent.Security;

/// <summary>
/// Axence-like light agent protection:
/// - automatic start
/// - service failure recovery (restart)
/// - failure flag so failed starts still recover
/// Does not block legitimate uninstall by an administrator with full SYSTEM rights.
/// </summary>
[SupportedOSPlatform("windows")]
public static class AgentProtect
{
    public static void ApplyServiceRecovery(ILogger log)
    {
        if (!OperatingSystem.IsWindows()) return;
        try
        {
            RunSc($"config {AgentInfo.ServiceName} start= auto", log);
            // Restart after 60s / 120s / 300s; reset fail count after 1 day.
            RunSc($"failure {AgentInfo.ServiceName} reset= 86400 actions= restart/60000/restart/120000/restart/300000", log);
            RunSc($"failureflag {AgentInfo.ServiceName} 1", log);
            log.LogInformation("AgentProtect: auto-start + recovery configured for {Service}", AgentInfo.ServiceName);
        }
        catch (Exception ex)
        {
            log.LogDebug(ex, "AgentProtect: could not harden service");
        }
    }

    private static void RunSc(string args, ILogger log)
    {
        using var p = Process.Start(new ProcessStartInfo
        {
            FileName = "sc.exe",
            Arguments = args,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        });
        if (p is null) return;
        p.WaitForExit(15_000);
        if (p.ExitCode != 0)
            log.LogDebug("AgentProtect: sc {Args} exit={Code}", args, p.ExitCode);
    }
}
