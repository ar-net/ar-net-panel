using System.Diagnostics;
using System.Runtime.Versioning;

namespace ArNet.Agent.Security;

/// <summary>
/// Light Axence-style agent protection: Windows service failure recovery (restart on crash).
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
            // Restart service after 60s / 120s / 300s on failure; reset fail count after 1 day.
            var args = $"failure {AgentInfo.ServiceName} reset= 86400 actions= restart/60000/restart/120000/restart/300000";
            using var p = Process.Start(new ProcessStartInfo
            {
                FileName = "sc.exe",
                Arguments = args,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            });
            p?.WaitForExit(15_000);
            log.LogInformation("AgentProtect: service recovery configured for {Service}", AgentInfo.ServiceName);
        }
        catch (Exception ex)
        {
            log.LogDebug(ex, "AgentProtect: could not set service recovery");
        }
    }
}
