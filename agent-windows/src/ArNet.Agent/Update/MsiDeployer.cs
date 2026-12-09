using System.Diagnostics;
using System.Text.Json;

namespace ArNet.Agent.Update;

/// <summary>Download a package from the panel downloads area and run msiexec / silent EXE.</summary>
public static class MsiDeployer
{
    public static async Task<(bool ok, string log)> RunAsync(Api.AgentApiClient client, JsonElement payload, CancellationToken ct)
    {
        var pkg = payload.TryGetProperty("package", out var p) ? p.GetString() ?? "" : "";
        pkg = Path.GetFileName(pkg);
        if (string.IsNullOrWhiteSpace(pkg))
            return (false, "package wymagane");
        var args = payload.TryGetProperty("args", out var a) ? a.GetString() ?? "" : "";

        var dir = Path.Combine(Path.GetTempPath(), "ArNetDeploy");
        Directory.CreateDirectory(dir);
        var dest = Path.Combine(dir, pkg);
        try
        {
            await client.DownloadToFileAsync($"agent/v1/package/download?name={Uri.EscapeDataString(pkg)}", dest, ct).ConfigureAwait(false);
            // MSI ServiceControl stops the service, but the interactive tray must go first
            // or ArNetAgentTray.exe stays locked and the upgrade fails mid-replace.
            if (OperatingSystem.IsWindows() && pkg.EndsWith(".msi", StringComparison.OrdinalIgnoreCase))
                PreStopTrayThenService();

            var psi = new ProcessStartInfo
            {
                FileName = pkg.EndsWith(".msi", StringComparison.OrdinalIgnoreCase) ? "msiexec.exe" : dest,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            if (pkg.EndsWith(".msi", StringComparison.OrdinalIgnoreCase))
                psi.Arguments = $"/i \"{dest}\" /qn /norestart {(args ?? "").Trim()}".Trim();
            else if (!string.IsNullOrWhiteSpace(args))
                psi.Arguments = args.Trim();

            using var proc = Process.Start(psi);
            if (proc is null) return (false, "nie uruchomiono procesu");
            var stdout = await proc.StandardOutput.ReadToEndAsync(ct).ConfigureAwait(false);
            var stderr = await proc.StandardError.ReadToEndAsync(ct).ConfigureAwait(false);
            await proc.WaitForExitAsync(ct).ConfigureAwait(false);
            var ok = proc.ExitCode is 0 or 3010;
            var msg = $"exit={proc.ExitCode} {stdout} {stderr}".Trim();
            return (ok, msg.Length > 500 ? msg[..500] : msg);
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }
        finally
        {
            try { if (File.Exists(dest)) File.Delete(dest); } catch { /* ignore */ }
        }
    }

    /// <summary>Tray first, then ArNetAgent / ArNetScanServer — same order as OTA ApplyUpdate.</summary>
    private static void PreStopTrayThenService()
    {
        RunTool("schtasks.exe", "/End /TN \"ArNetAgentTray\"", 15_000);
        RunTool("schtasks.exe", "/Change /TN \"ArNetAgentTray\" /DISABLE", 15_000);
        RunTool("taskkill.exe", "/IM ArNetAgentTray.exe /F", 10_000);
        for (var i = 0; i < 20 && Process.GetProcessesByName("ArNetAgentTray").Length > 0; i++)
            Thread.Sleep(500);
        RunTool("taskkill.exe", "/IM ArNetRemoteHelper.exe /F", 10_000);
        foreach (var svc in new[] { "ArNetAgent", "ArNetScanServer" })
        {
            RunTool("sc.exe", $"stop {svc}", 60_000);
            for (var i = 0; i < 30; i++)
            {
                try
                {
                    using var q = Process.Start(new ProcessStartInfo
                    {
                        FileName = "sc.exe",
                        Arguments = $"query {svc}",
                        UseShellExecute = false,
                        CreateNoWindow = true,
                        RedirectStandardOutput = true,
                        RedirectStandardError = true,
                    });
                    if (q is null) break;
                    var output = q.StandardOutput.ReadToEnd();
                    q.WaitForExit(15_000);
                    if (!output.Contains("RUNNING", StringComparison.OrdinalIgnoreCase)
                        && !output.Contains("STOP_PENDING", StringComparison.OrdinalIgnoreCase))
                        break;
                }
                catch { break; }
                Thread.Sleep(1000);
            }
        }
        RunTool("taskkill.exe", "/IM ArNetAgentTray.exe /F", 10_000);
    }

    private static void RunTool(string fileName, string arguments, int waitMs)
    {
        try
        {
            using var p = Process.Start(new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            });
            p?.WaitForExit(waitMs);
        }
        catch { /* best-effort */ }
    }
}
