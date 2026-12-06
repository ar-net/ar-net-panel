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
    private const string RegInternetSettings =
        @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

    /// <summary>Applies or reverts the MITM proxy PAC configuration.</summary>
    /// <param name="enabled">True = write PAC + set registry; false = clean up.</param>
    /// <param name="panelHost">Hostname/IP of the panel (used as proxy upstream hint in PAC).</param>
    /// <param name="dataDir">Directory where the PAC file is written.</param>
    /// <param name="log">Logger for diagnostics.</param>
    public static void Apply(bool enabled, string panelHost, string dataDir, ILogger log)
    {
        if (!OperatingSystem.IsWindows()) return;

        var pacPath = Path.Combine(dataDir, "proxy.pac");

        if (!enabled)
        {
            ClearProxy(log);
            TryDelete(pacPath, log);
            return;
        }

        // Build a minimal PAC that bypasses localhost and routes everything
        // else through the panel host on port 3128 (future nv-proxy port).
        var pac = $"""
            function FindProxyForURL(url, host) {{
                if (isPlainHostName(host) || host === "127.0.0.1" || host === "localhost")
                    return "DIRECT";
                return "PROXY {panelHost}:3128; DIRECT";
            }}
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
        log.LogInformation("MitmProxy: PAC zapisany ({Path}); proxy gotowy do aktywacji po uruchomieniu nv-proxy.", pacPath);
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
