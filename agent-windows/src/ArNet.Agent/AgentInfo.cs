using System.Diagnostics;
using System.Reflection;

namespace ArNet.Agent;

internal static class AgentInfo
{
    public const string EndpointServiceName = "ArNetAgent";
    public const string ScanServerServiceName = "ArNetScanServer";

    /// <summary>
    /// SCM service name for this process. Scan Server MSI installs <see cref="ScanServerServiceName"/>;
    /// endpoint MSI installs <see cref="EndpointServiceName"/>. Must match AddWindowsService or the
    /// service fails to connect to SCM and never enrolls (invisible in the panel).
    /// </summary>
    public static string ServiceName { get; private set; } = ResolveServiceName();

    public static string Version { get; } =
        (typeof(AgentInfo).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "0.0.0")
        .Split('+')[0];

    /// <summary>Windows service Description shown in services.msc (includes version).</summary>
    public static string ServiceDescription =>
        string.Equals(ServiceName, ScanServerServiceName, StringComparison.OrdinalIgnoreCase)
            ? $"Ar-Net Scan Server {Version} — LAN discovery/SNMP probe; outbound mTLS :9443 only."
            : $"Ar-Net Control Panel — agent {Version} (heartbeat, inwentaryzacja; polaczenia wylacznie wychodzace mTLS :9443).";

    /// <summary>Detect endpoint vs scan_server from install directory (before options load).</summary>
    public static string ResolveServiceName()
    {
        try
        {
            var dir = AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            if (dir.EndsWith("ScanServer", StringComparison.OrdinalIgnoreCase))
                return ScanServerServiceName;
            // Staged OTA extract under …\ScanServer\update\ still belongs to the scan service.
            if (dir.Contains($"{Path.DirectorySeparatorChar}ScanServer{Path.DirectorySeparatorChar}", StringComparison.OrdinalIgnoreCase)
                || dir.Contains("/ScanServer/", StringComparison.OrdinalIgnoreCase))
                return ScanServerServiceName;
        }
        catch
        {
            // Fall through to endpoint name.
        }
        return EndpointServiceName;
    }

    public static void ConfigureFromOptions(Configuration.AgentOptions options)
    {
        if (options.IsScanServer)
            ServiceName = ScanServerServiceName;
        else
            ServiceName = ResolveServiceName();
    }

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
