using System.Diagnostics;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.Json;
using ArNet.Agent.Api;
using ArNet.Agent.Configuration;

namespace ArNet.Agent.Update;

/// <summary>
/// Downloads the latest agent ZIP over mTLS, verifies its publisher signature, extracts the exe
/// (and optional remote-desktop helper), then launches <c>--apply-update</c> and exits so the
/// apply helper can replace binaries.
/// </summary>
public static class SelfUpdater
{
    public const string ApplyArg = "--apply-update";
    internal const string PublisherKeyFile = "update-publisher.pem";
    internal const string UpdateFormat = "arnet-signed-update-v1";
    internal const string AgentExeName = "ArNetAgent.exe";
    internal const string RemoteHelperExeName = "ArNetRemoteHelper.exe";

    public static async Task<(bool ok, string log)> RunAsync(AgentApiClient client, JsonElement payload, AgentOptions options, ILogger log, CancellationToken ct)
    {
        var target = payload.TryGetProperty("target_version", out var tv) ? tv.GetString() ?? "" : "";
        var shaExpect = (payload.TryGetProperty("sha256", out var sh) ? sh.GetString() ?? "" : "").ToLowerInvariant();
        var signature = payload.TryGetProperty("package_signature", out var sig) && sig.ValueKind == JsonValueKind.String ? sig.GetString() : null;

        if (string.IsNullOrEmpty(shaExpect) || shaExpect.Length != 64)
            return (false, "payload: brak prawidłowego sha256");
        if (string.IsNullOrEmpty(signature) || signature.Length > 108)
            return (false, "payload: brak prawidłowego podpisu paczki");

        var force = payload.TryGetProperty("force", out var f) && f.ValueKind == JsonValueKind.True;
        if (!force && !string.IsNullOrEmpty(target) && CompareVersion(AgentInfo.Version, target) >= 0)
            return (true, $"już na {AgentInfo.Version} (≥ {target}) — pominięto");

        var trustDir = ResolveTrustDir(options.DataDir);
        var updateDir = Path.Combine(trustDir, "update");
        Directory.CreateDirectory(updateDir);
        var zipPath = Path.Combine(updateDir, "package.zip");
        var newExe = Path.Combine(updateDir, AgentExeName);
        var newHelper = Path.Combine(updateDir, RemoteHelperExeName);

        log.LogInformation("Pobieram paczkę aktualizacji ({Target})…", target);
        await client.DownloadToFileAsync("agent/v1/package/download", zipPath, ct).ConfigureAwait(false);

        var shaActual = await Sha256FileAsync(zipPath, ct).ConfigureAwait(false);
        if (!string.Equals(shaActual, shaExpect, StringComparison.OrdinalIgnoreCase))
            return (false, $"SHA-256 niezgodne: oczekiwano {shaExpect}, otrzymano {shaActual}");

        var (verified, error) = VerifyAndExtract(zipPath, Path.Combine(trustDir, PublisherKeyFile), signature, newExe, newHelper);
        if (!verified) return (false, error);

        var currentExe = Environment.ProcessPath
            ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "ArNet", "Agent", AgentExeName);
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
        return (true, $"pobrano {target}, podpis wydawcy poprawny, sha={shaActual[..12]}…, helper uruchomiony");
    }

    internal static bool VerifyPackage(string zipPath, string publicKeyPath, string signatureBase64)
    {
        var pem = File.ReadAllText(publicKeyPath);
        var fields = System.Security.Cryptography.PemEncoding.Find(pem);
        if (!pem.AsSpan(fields.Label).SequenceEqual("PUBLIC KEY"))
            throw new CryptographicException("wymagany jest publiczny klucz PEM (SubjectPublicKeyInfo)");
        using var key = ECDsa.Create();
        key.ImportFromPem(pem);
        if (key.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7")
            throw new CryptographicException("wymagany jest klucz ECDSA P-256");
        var signature = Convert.FromBase64String(signatureBase64);
        if (signature.Length is < 8 or > 72) return false;
        using var package = File.OpenRead(zipPath);
        return key.VerifyData(package, signature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
    }

    internal static (bool ok, string error) VerifyAndExtract(string zipPath, string publicKeyPath, string signature, string newExe, string? newHelper = null)
    {
        try
        {
            if (!VerifyPackage(zipPath, publicKeyPath, signature))
                return (false, "podpis paczki nie jest prawidłowy dla zaufanego klucza wydawcy");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException or FormatException or ArgumentException)
        {
            return (false, $"nie można zweryfikować podpisu paczki: {ex.Message}");
        }

        if (File.Exists(newExe)) File.Delete(newExe);
        if (newHelper != null && File.Exists(newHelper)) File.Delete(newHelper);
        if (!ExtractPackage(zipPath, newExe, newHelper))
            return (false, "paczka nie zawiera znacznika aktualizacji z weryfikacją podpisu");
        if (!File.Exists(newExe) || new FileInfo(newExe).Length < 1024)
            return (false, "nie znaleziono ArNetAgent.exe w paczce");
        return (true, "");
    }

    /// <summary>Separate process: wait for exe unlock, replace binary (+ remote helper), start Windows service.</summary>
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
            var target = Path.Combine(installDir, AgentExeName);
            var backup = Path.Combine(installDir, AgentExeName + ".prev");
            var helperSrc = Path.Combine(Path.GetDirectoryName(newExePath) ?? "", RemoteHelperExeName);
            var helperDst = Path.Combine(installDir, RemoteHelperExeName);
            Directory.CreateDirectory(installDir);

            if (OperatingSystem.IsWindows())
                RunSc("stop", AgentInfo.ServiceName);

            if (File.Exists(target))
            {
                try { File.Copy(target, backup, overwrite: true); }
                catch (Exception ex) { Console.Error.WriteLine("backup n-1 failed: " + ex.Message); }
            }

            var copied = false;
            for (var i = 0; i < 60; i++)
            {
                try
                {
                    File.Copy(newExePath, target, overwrite: true);
                    if (File.Exists(helperSrc))
                        File.Copy(helperSrc, helperDst, overwrite: true);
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
            {
                RunSc("start", AgentInfo.ServiceName);
                Thread.Sleep(3000);
                if (!ServiceRunning(AgentInfo.ServiceName) && File.Exists(backup))
                {
                    Console.Error.WriteLine("new binary failed to stay running — rolling back to n-1");
                    try
                    {
                        RunSc("stop", AgentInfo.ServiceName);
                        File.Copy(backup, target, overwrite: true);
                        RunSc("start", AgentInfo.ServiceName);
                        return 4;
                    }
                    catch (Exception ex)
                    {
                        Console.Error.WriteLine(ex);
                        return 5;
                    }
                }
            }

            try { File.Delete(newExePath); } catch (Exception) { }
            try { if (File.Exists(helperSrc)) File.Delete(helperSrc); } catch (Exception) { }
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine(ex);
            return 1;
        }
    }

    private static bool ServiceRunning(string service)
    {
        try
        {
            using var p = Process.Start(new ProcessStartInfo
            {
                FileName = "sc.exe",
                Arguments = $"query {service}",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            });
            if (p is null) return false;
            var output = p.StandardOutput.ReadToEnd();
            p.WaitForExit(15_000);
            return output.Contains("RUNNING", StringComparison.OrdinalIgnoreCase);
        }
        catch { return false; }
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

    private static bool ExtractPackage(string zipPath, string destExe, string? destHelper)
    {
        using var zip = ZipFile.OpenRead(zipPath);
        var markers = zip.Entries.Where(e => e.Name.Equals("update-format.txt", StringComparison.OrdinalIgnoreCase)).ToArray();
        if (markers.Length != 1 || markers[0].Length != UpdateFormat.Length) return false;
        using (var marker = new StreamReader(markers[0].Open()))
            if (marker.ReadToEnd() != UpdateFormat) return false;
        var entry = zip.Entries.FirstOrDefault(e =>
            e.Name.Equals(AgentExeName, StringComparison.OrdinalIgnoreCase) && e.Length > 0)
            ?? throw new InvalidOperationException("Brak ArNetAgent.exe w ZIP");
        entry.ExtractToFile(destExe, overwrite: true);
        if (destHelper != null)
        {
            var helper = zip.Entries.FirstOrDefault(e =>
                e.Name.Equals(RemoteHelperExeName, StringComparison.OrdinalIgnoreCase) && e.Length > 0);
            if (helper != null)
                helper.ExtractToFile(destHelper, overwrite: true);
        }
        return true;
    }

    /// <summary>Install dir on Windows (SYSTEM/service); falls back to <paramref name="dataDir"/> when not writable (tests/dev).</summary>
    private static string ResolveTrustDir(string dataDir)
    {
        if (!OperatingSystem.IsWindows()) return dataDir;
        var install = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "ArNet", "Agent");
        try
        {
            Directory.CreateDirectory(Path.Combine(install, "update"));
            return install;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            return dataDir;
        }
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
