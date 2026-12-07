using System.IO;
using System.Net.NetworkInformation;
using System.Runtime.Versioning;
using Microsoft.Win32;

namespace ArNet.Agent.Activity;

/// <summary>
/// Light MITM preparation stub — when the activity policy flag
/// <c>mitm_enabled</c> is true the agent:
/// <list type="bullet">
///   <item>Writes a minimal PAC (Proxy Auto-Config) file to the agent data
///         directory so a future transparent proxy can reference it.</item>
///   <item>Sets the Windows Internet Options proxy via HKCU (user) and
///         optionally HKLM (machine-wide) registry keys to point to the PAC
///         file, following the same pattern used by enterprise group-policy
///         proxy deployment.</item>
/// </list>
/// No actual traffic interception is performed here — the sidecar process
/// (nv-proxy or similar) would need to be deployed separately and reference
/// the generated PAC.  Disabling the flag removes the registry keys and
/// deletes the PAC file.
/// </summary>
[SupportedOSPlatform("windows")]
public static class MitmProxy
{
    private const string ListenHost = "127.0.0.1";
    private const string RegInternetSettings =
        @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

    /// <summary>Applies or reverts the MITM proxy PAC configuration.</summary>
    /// <param name="enabled">True = write PAC + set registry; false = clean up.</param>
    /// <param name="dataDir">Directory where the PAC file is written.</param>
    /// <param name="log">Logger for diagnostics.</param>
    public static void Apply(bool enabled, string dataDir, ILogger log)
    {
        if (!OperatingSystem.IsWindows()) return;

        var pacPath = Path.Combine(dataDir, "proxy.pac");

        if (!enabled)
        {
            ClearProxy(log);
            TryDelete(pacPath, log);
            return;
        }

        // Route HTTP/HTTPS through the in-process local proxy (PAC + optional MITM prep).
        // $$""" so a single { in PAC JS is literal; {{expr}} interpolates.
        var pac = $$"""
            function FindProxyForURL(url, host) {
                if (isPlainHostName(host) || shExpMatch(host, "*.local") || host === "127.0.0.1" || host === "localhost")
                    return "DIRECT";
                if (isInNet(host, "10.0.0.0", "255.0.0.0") || isInNet(host, "172.16.0.0", "255.240.0.0") || isInNet(host, "192.168.0.0", "255.255.0.0"))
                    return "DIRECT";
                return "PROXY {{ListenHost}}:{{LocalHttpProxy.ListenPort}}; DIRECT";
            }
            """;

        try
        {
            Directory.CreateDirectory(dataDir);
            File.WriteAllText(pacPath, pac);
        }
        catch (Exception ex)
        {
            log.LogWarning(ex, "MitmProxy: nie można zapisać PAC do {Path}", pacPath);
            return;
        }

        // Set AutoConfigURL in HKCU (always) — no elevation required.
        SetProxyPac("file://" + pacPath.Replace('\\', '/'), log);
        log.LogInformation("MitmProxy: PAC written ({Path}); local proxy {Host}:{Port}", pacPath, ListenHost, LocalHttpProxy.ListenPort);
    }

    // ── private helpers ──────────────────────────────────────────────────────

    private static void SetProxyPac(string pacUrl, ILogger log)
    {
        try
        {
            using var key = Registry.CurrentUser.CreateSubKey(RegInternetSettings, writable: true);
            key?.SetValue("AutoConfigURL", pacUrl, RegistryValueKind.String);
            key?.SetValue("ProxyEnable", 0, RegistryValueKind.DWord); // PAC takes precedence
            log.LogInformation("MitmProxy: HKCU AutoConfigURL = {Url}", pacUrl);
        }
        catch (Exception ex)
        {
            log.LogWarning(ex, "MitmProxy: nie można ustawić HKCU proxy.");
        }
    }

    private static void ClearProxy(ILogger log)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RegInternetSettings, writable: true);
            if (key == null) return;
            key.DeleteValue("AutoConfigURL", throwOnMissingValue: false);
            key.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
            log.LogInformation("MitmProxy: HKCU proxy wyczyszczony.");
        }
        catch (Exception ex)
        {
            log.LogWarning(ex, "MitmProxy: nie można wyczyścić HKCU proxy.");
        }
    }

    private static void TryDelete(string path, ILogger log)
    {
        try { if (File.Exists(path)) File.Delete(path); }
        catch (Exception ex) { log.LogWarning(ex, "MitmProxy: nie można usunąć {Path}", path); }
    }
}
