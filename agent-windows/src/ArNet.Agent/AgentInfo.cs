using System.Diagnostics;
using System.Reflection;

namespace ArNet.Agent;

internal static class AgentInfo
{
    public const string ServiceName = "ArNetAgent";

    public static string Version { get; } =
        (typeof(AgentInfo).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "0.0.0")
        .Split('+')[0];

    /// <summary>Windows service Description shown in services.msc (includes version).</summary>
    public static string ServiceDescription =>
        $"Ar-Net Control Panel — agent {Version} (heartbeat, inwentaryzacja; polaczenia wylacznie wychodzace mTLS :9443).";

    /// <summary>Best-effort refresh of the installed service description (e.g. after OTA).</summary>
    public static void RefreshWindowsServiceDescription()
    {
        if (!OperatingSystem.IsWindows()) return;
        try
        {
            using var p = Process.Start(new ProcessStartInfo
            {
                FileName = "sc.exe",
                Arguments = $"description {ServiceName} \"{ServiceDescription}\"",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            });
            p?.WaitForExit(15_000);
        }
        catch
        {
            // Non-fatal: description is cosmetic.
        }
    }
}
