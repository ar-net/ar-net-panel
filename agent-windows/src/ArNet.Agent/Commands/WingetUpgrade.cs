using System.Diagnostics;
using System.Text.Json;

namespace ArNet.Agent.Commands;

/// <summary>
/// winget_upgrade: silent WinGet package upgrade (nVision 18 channel parity, light).
/// </summary>
internal static class WingetUpgrade
{
    public static (bool ok, string msg) Run(JsonElement payload)
    {
        if (!OperatingSystem.IsWindows())
            return (false, "winget_upgrade is Windows-only");

        var packageId = payload.TryGetProperty("package_id", out var p) ? p.GetString()?.Trim() ?? "" : "";
        if (string.IsNullOrWhiteSpace(packageId))
            return (false, "package_id required");
        if (packageId.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0 || packageId.Contains(' '))
        {
            // Allow dots and hyphens typical of WinGet IDs; reject path separators/spaces.
            if (packageId.Contains('/') || packageId.Contains('\\') || packageId.Contains('"'))
                return (false, "invalid package_id");
        }

        var winget = ResolveWinget();
        if (winget == null)
            return (false, "winget.exe not found (install App Installer)");

        try
        {
            using var proc = Process.Start(new ProcessStartInfo
            {
                FileName = winget,
                Arguments = $"upgrade --id \"{packageId}\" --silent --accept-package-agreements --accept-source-agreements --disable-interactivity",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            });
            if (proc == null)
                return (false, "failed to start winget");
            var stdout = proc.StandardOutput.ReadToEnd();
            var stderr = proc.StandardError.ReadToEnd();
            if (!proc.WaitForExit(10 * 60 * 1000))
            {
                try { proc.Kill(entireProcessTree: true); } catch { /* ignore */ }
                return (false, "winget timed out");
            }
            var log = (stdout + "\n" + stderr).Trim();
            if (log.Length > 4000) log = log[^4000..];
            if (proc.ExitCode == 0)
                return (true, "upgraded " + packageId + (log.Length > 0 ? ": " + log : ""));
            // Exit  -1978335189 / -1978335212 often mean already up to date / not found.
            return (false, "winget exit " + proc.ExitCode + (log.Length > 0 ? ": " + log : ""));
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }
    }

    private static string? ResolveWinget() => ResolveWingetPath();

    /// <summary>Shared WinGet path resolution for upgrade + inventory.</summary>
    internal static string? ResolveWingetPath()
    {
        var candidates = new[]
        {
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "Microsoft", "WindowsApps", "winget.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                "WindowsApps", "Microsoft.DesktopAppInstaller_8wekyb3d8bbwe", "winget.exe"),
            "winget.exe",
        };
        foreach (var c in candidates)
        {
            try
            {
                if (c == "winget.exe")
                {
                    // Rely on PATH.
                    return c;
                }
                if (File.Exists(c)) return c;
            }
            catch { /* ignore */ }
        }
        return "winget.exe";
    }
}
