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
}
