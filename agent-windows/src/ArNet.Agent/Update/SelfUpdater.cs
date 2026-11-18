using System.Diagnostics;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.Json;
using ArNet.Agent.Api;
using ArNet.Agent.Configuration;

namespace ArNet.Agent.Update;

/// <summary>
/// Downloads the latest agent ZIP over mTLS, verifies SHA-256, extracts the exe,
/// then launches <c>--apply-update</c> and exits so the helper can replace the binary.
/// </summary>
public static class SelfUpdater
{
    public const string ApplyArg = "--apply-update";

    public static async Task<(bool ok, string log)> RunAsync(AgentApiClient client, JsonElement payload, AgentOptions options, ILogger log, CancellationToken ct)
    {
        var target = payload.TryGetProperty("target_version", out var tv) ? tv.GetString() ?? "" : "";
        var shaExpect = (payload.TryGetProperty("sha256", out var sh) ? sh.GetString() ?? "" : "").ToLowerInvariant();
        var downloadPath = payload.TryGetProperty("download_path", out var dp) ? dp.GetString() : null;
        if (string.IsNullOrEmpty(downloadPath)) downloadPath = "agent/v1/package/download";
        downloadPath = downloadPath.TrimStart('/');

        if (string.IsNullOrEmpty(shaExpect) || shaExpect.Length != 64)
            return (false, "payload: brak prawidłowego sha256");

        var force = payload.TryGetProperty("force", out var f) && f.ValueKind == JsonValueKind.True;
        if (!force && !string.IsNullOrEmpty(target) && CompareVersion(AgentInfo.Version, target) >= 0)
            return (true, $"już na {AgentInfo.Version} (≥ {target}) — pominięto");

        var updateDir = Path.Combine(options.DataDir, "update");
        Directory.CreateDirectory(updateDir);
        var zipPath = Path.Combine(updateDir, "package.zip");
        var newExe = Path.Combine(updateDir, "ArNetAgent.exe");

        log.LogInformation("Pobieram paczkę aktualizacji ({Target})…", target);
        await client.DownloadToFileAsync(downloadPath, zipPath, ct).ConfigureAwait(false);

        var shaActual = await Sha256FileAsync(zipPath, ct).ConfigureAwait(false);
        if (!string.Equals(shaActual, shaExpect, StringComparison.OrdinalIgnoreCase))
            return (false, $"SHA-256 niezgodne: oczekiwano {shaExpect}, otrzymano {shaActual}");

        if (File.Exists(newExe)) File.Delete(newExe);
        ExtractAgentExe(zipPath, newExe);
        if (!File.Exists(newExe) || new FileInfo(newExe).Length < 1024)
            return (false, "nie znaleziono ArNetAgent.exe w paczce");

        var currentExe = Environment.ProcessPath
            ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "ArNet", "Agent", "ArNetAgent.exe");
        var psi = new ProcessStartInfo
        {
            FileName = currentExe,
            Arguments = $"{ApplyArg} \"{newExe}\"",
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = Path.GetDirectoryName(currentExe) ?? options.DataDir,
        };
        Process.Start(psi);
        log.LogInformation("Uruchomiono helper aktualizacji; kończę proces usługi.");
        _ = Task.Run(async () =>
        {
            await Task.Delay(1500, CancellationToken.None).ConfigureAwait(false);
            Environment.Exit(0);
        });
        return (true, $"pobrano {target}, sha={shaActual[..12]}…, helper uruchomiony");
    }

    /// <summary>Separate process: wait for exe unlock, replace binary, start Windows service.</summary>
    public static int ApplyUpdate(string newExePath)
    {
        try
        {
            if (!File.Exists(newExePath))
            {
                Console.Error.WriteLine("Brak pliku: " + newExePath);
                return 2;
            }
            var installDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "ArNet", "Agent");
            var target = Path.Combine(installDir, "ArNetAgent.exe");
            Directory.CreateDirectory(installDir);

            if (OperatingSystem.IsWindows())
                RunSc("stop", AgentInfo.ServiceName);

            var copied = false;
            for (var i = 0; i < 60; i++)
            {
                try
                {
                    File.Copy(newExePath, target, overwrite: true);
                    copied = true;
                    break;
                }
                catch (IOException) when (i < 59)
                {
                    Thread.Sleep(1000);
                }
            }
            if (!copied) return 3;

            if (OperatingSystem.IsWindows())
                RunSc("start", AgentInfo.ServiceName);

            try { File.Delete(newExePath); } catch (Exception) { }
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine(ex);
            return 1;
        }
    }

    private static void RunSc(string action, string service)
    {
        try
        {
            using var p = Process.Start(new ProcessStartInfo
            {
                FileName = "sc.exe",
                Arguments = $"{action} {service}",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            });
            p?.WaitForExit(60_000);
        }
        catch (Exception) { }
    }

    private static void ExtractAgentExe(string zipPath, string destExe)
    {
        using var zip = ZipFile.OpenRead(zipPath);
        var entry = zip.Entries.FirstOrDefault(e =>
            e.Name.Equals("ArNetAgent.exe", StringComparison.OrdinalIgnoreCase) && e.Length > 0)
            ?? throw new InvalidOperationException("Brak ArNetAgent.exe w ZIP");
        entry.ExtractToFile(destExe, overwrite: true);
    }

    private static async Task<string> Sha256FileAsync(string path, CancellationToken ct)
    {
        await using var fs = File.OpenRead(path);
        var hash = await SHA256.HashDataAsync(fs, ct).ConfigureAwait(false);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    internal static int CompareVersion(string a, string b)
    {
        static int[] Parts(string v)
        {
            v = v.Trim().TrimStart('v');
            var cut = v.IndexOfAny(new[] { '-', '+' });
            if (cut >= 0) v = v[..cut];
            var p = v.Split('.', 3);
            var o = new int[3];
            for (var i = 0; i < p.Length && i < 3; i++) int.TryParse(p[i], out o[i]);
            return o;
        }
        var pa = Parts(a); var pb = Parts(b);
        for (var i = 0; i < 3; i++)
            if (pa[i] != pb[i]) return pa[i].CompareTo(pb[i]);
        return 0;
    }
}
