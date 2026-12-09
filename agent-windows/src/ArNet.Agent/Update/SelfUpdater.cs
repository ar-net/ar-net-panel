using System.Diagnostics;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ArNet.Agent.Api;
using ArNet.Agent.Configuration;
using Microsoft.Win32;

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
    internal const string TrayExeName = "ArNetAgentTray.exe";
    internal const string TrayIconName = "arnet-agent.ico";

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

        var role = payload.TryGetProperty("agent_role", out var ar) && ar.ValueKind == JsonValueKind.String
            ? (ar.GetString() ?? "")
            : "";
        if (string.IsNullOrWhiteSpace(role))
            role = options.IsScanServer ? AgentOptions.RoleScanServer : AgentOptions.RoleEndpoint;
        var isScan = string.Equals(role, AgentOptions.RoleScanServer, StringComparison.OrdinalIgnoreCase)
                     || options.IsScanServer
                     || string.Equals(AgentInfo.ServiceName, AgentInfo.ScanServerServiceName, StringComparison.OrdinalIgnoreCase);

        // Staging may fall back to DataDir when Program Files is not writable, but the
        // publisher trust anchor is resolved independently (Program Files, DataDir, exe dir).
        var trustDir = ResolveTrustDir(options.DataDir, isScan);
        var updateDir = Path.Combine(trustDir, "update");
        Directory.CreateDirectory(updateDir);
        var zipPath = Path.Combine(updateDir, "package.zip");
        var newExe = Path.Combine(updateDir, AgentExeName);
        var newHelper = Path.Combine(updateDir, RemoteHelperExeName);

        var publisherKeyPath = ResolvePublisherKeyPath(options.DataDir);
        if (publisherKeyPath is null)
            return (false, $"brak lokalnego klucza wydawcy ({PublisherKeyFile}) — zainstaluj klucz (Install-ArNetAgent / Set-UpdatePublisherKey / MSI) lub ponów OTA po deploy_msi");

        var downloadRel = "agent/v1/package/download";
        if (payload.TryGetProperty("download_path", out var dp) && dp.ValueKind == JsonValueKind.String)
        {
            var p = (dp.GetString() ?? "").Trim().TrimStart('/');
            if (p.StartsWith("agent/v1/package/download", StringComparison.OrdinalIgnoreCase))
                downloadRel = p;
        }
        else if (payload.TryGetProperty("package_name", out var pn) && pn.ValueKind == JsonValueKind.String)
        {
            var name = Path.GetFileName(pn.GetString() ?? "");
            if (!string.IsNullOrWhiteSpace(name))
                downloadRel = $"agent/v1/package/download?name={Uri.EscapeDataString(name)}";
        }
        else if (isScan)
        {
            downloadRel = "agent/v1/package/download?role=scan_server";
        }

        log.LogInformation("Pobieram paczkę aktualizacji ({Target}, role={Role}) z {Path}…", target, role, downloadRel);
        await client.DownloadToFileAsync(downloadRel, zipPath, ct).ConfigureAwait(false);

        var shaActual = await Sha256FileAsync(zipPath, ct).ConfigureAwait(false);
        if (!string.Equals(shaActual, shaExpect, StringComparison.OrdinalIgnoreCase))
            return (false, $"SHA-256 niezgodne: oczekiwano {shaExpect}, otrzymano {shaActual}");

        var (verified, error) = VerifyAndExtract(zipPath, publisherKeyPath, signature, newExe, isScan ? null : newHelper);
        if (!verified) return (false, error);

        // After a verified package, refresh the trust anchor into both install roots so
        // hosts that previously only had the key in one location keep working.
        try { InstallPublisherKeyFromPackage(zipPath, options.DataDir, log); }
        catch (Exception ex) { log.LogWarning(ex, "Could not refresh publisher key from package"); }

        // Run apply from the *new* binary in the update staging dir — never from the
        // installed service exe (that lock prevented File.Copy and left the service stopped).
        if (!LaunchApplyHelper(newExe, log))
            return (false, "nie udało się uruchomić helpera aktualizacji");
        // Belt-and-suspenders: detached delayed sc start in case apply races with SCM.
        LaunchServiceStartSafetyNet(log);
        log.LogInformation("Uruchomiono helper aktualizacji z paczki; kończę proces usługi.");
        _ = Task.Run(async () =>
        {
            await Task.Delay(800, CancellationToken.None).ConfigureAwait(false);
            Environment.Exit(0);
        });
        return (true, $"pobrano {target}, podpis wydawcy poprawny, sha={shaActual[..12]}…, helper uruchomiony");
    }

    /// <summary>
    /// Starts <paramref name="stagedExe"/> with <see cref="ApplyArg"/> in a detached process
    /// so it survives when the service host exits.
    /// </summary>
    private static bool LaunchApplyHelper(string stagedExe, ILogger log)
    {
        try
        {
            var workDir = Path.GetDirectoryName(stagedExe) ?? Path.GetTempPath();
            var args = $"{ApplyArg} \"{stagedExe}\"";
            if (OperatingSystem.IsWindows())
            {
                // cmd start detaches from the service process tree / job object.
                var psi = new ProcessStartInfo
                {
                    FileName = "cmd.exe",
                    Arguments = $"/c start \"ArNetApply\" /b \"{stagedExe}\" {args}",
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    WorkingDirectory = workDir,
                };
                using var p = Process.Start(psi);
                if (p is null) return false;
                p.WaitForExit(15_000);
                return true;
            }

            using var proc = Process.Start(new ProcessStartInfo
            {
                FileName = stagedExe,
                Arguments = args,
                UseShellExecute = false,
                CreateNoWindow = true,
                WorkingDirectory = workDir,
            });
            return proc is not null;
        }
        catch (Exception ex)
        {
            log.LogError(ex, "LaunchApplyHelper failed");
            return false;
        }
    }

    /// <summary>
    /// Detached watchdog: <c>sc start ArNetAgent</c> after 45s and 120s so the service
    /// comes back even if the apply helper's first start raced with STOP_PENDING.
    /// </summary>
    private static void LaunchServiceStartSafetyNet(ILogger log)
    {
        if (!OperatingSystem.IsWindows()) return;
        try
        {
            var svc = AgentInfo.ServiceName;
            var psi = new ProcessStartInfo
            {
                FileName = "cmd.exe",
                Arguments = "/c start \"ArNetSvcNet\" /b cmd /c "
                    + $"\"timeout /t 45 /nobreak >nul & sc start {svc} & timeout /t 75 /nobreak >nul & sc start {svc}\"",
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            Process.Start(psi)?.Dispose();
        }
        catch (Exception ex)
        {
            log.LogWarning(ex, "service start safety net not launched");
        }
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
        var logPath = Path.Combine(Path.GetDirectoryName(newExePath) ?? Path.GetTempPath(), "apply-update.log");
        void Log(string msg)
        {
            var line = $"{DateTime.UtcNow:O} {msg}";
            try { File.AppendAllText(logPath, line + Environment.NewLine); } catch { /* best-effort */ }
            Console.Error.WriteLine(line);
        }

        try
        {
            if (!File.Exists(newExePath))
            {
                Log("Brak pliku: " + newExePath);
                return 2;
            }
            var stageDir = Path.GetDirectoryName(newExePath) ?? "";
            var isScan = ResolveIsScanServer(stageDir, newExePath);
            if (isScan)
                AgentInfo.ConfigureFromOptions(new AgentOptions { AgentRole = AgentOptions.RoleScanServer });
            var installDir = ResolveInstallDir(isScan);
            var target = Path.Combine(installDir, AgentExeName);
            var backup = Path.Combine(installDir, AgentExeName + ".prev");
            var helperSrc = Path.Combine(stageDir, RemoteHelperExeName);
            var helperDst = Path.Combine(installDir, RemoteHelperExeName);
            var traySrc = Path.Combine(stageDir, TrayExeName);
            var trayDst = Path.Combine(installDir, TrayExeName);
            var trayIconSrc = Path.Combine(stageDir, TrayIconName);
            var trayIconDst = Path.Combine(installDir, TrayIconName);
            var pemSrc = Path.Combine(stageDir, PublisherKeyFile);
            var defaultsUrlSrc = Path.Combine(stageDir, "install-defaults.url");
            var defaultsPinSrc = Path.Combine(stageDir, "install-defaults.pin");
            Directory.CreateDirectory(installDir);
            Log($"apply from {newExePath} -> {target} (role={(isScan ? "scan_server" : "endpoint")}, svc={AgentInfo.ServiceName})");

            if (OperatingSystem.IsWindows())
            {
                // Endpoint: tray first then service. Scan Server has no tray — service only.
                if (isScan)
                {
                    Log("update shutdown: scan_server — stop ArNetScanServer only");
                    RunSc("stop", AgentInfo.ScanServerServiceName);
                    if (!WaitUntilNotRunning(AgentInfo.ScanServerServiceName, 90))
                        Log("WARNING: ArNetScanServer still RUNNING after stop — will retry replace");
                }
                else
                {
                    StopTrayThenServiceForUpdate(Log);
                }
            }

            if (File.Exists(target))
            {
                try { File.Copy(target, backup, overwrite: true); }
                catch (Exception ex) { Log("backup n-1 failed: " + ex.Message); }
            }

            var copied = false;
            for (var i = 0; i < 90; i++)
            {
                try
                {
                    // Prefer replace via temp+move when the target is still briefly locked.
                    var tmp = target + ".new";
                    File.Copy(newExePath, tmp, overwrite: true);
                    if (File.Exists(target))
                    {
                        try { File.Replace(tmp, target, backup, ignoreMetadataErrors: true); }
                        catch (IOException)
                        {
                            File.Delete(target);
                            File.Move(tmp, target);
                        }
                    }
                    else
                    {
                        File.Move(tmp, target);
                    }
                    // Tray / remote helper: endpoint agent only. Scan Server MSI has neither.
                    if (!isScan)
                    {
                        if (File.Exists(helperSrc))
                            File.Copy(helperSrc, helperDst, overwrite: true);
                        EnsureStagedTrayFromPackage(stageDir, Log);
                        if (File.Exists(traySrc))
                        {
                            try { File.Copy(traySrc, trayDst, overwrite: true); }
                            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                            {
                                Log("tray copy: " + ex.Message);
                                StopTrayProcesses(Log);
                                File.Copy(traySrc, trayDst, overwrite: true);
                            }
                        }
                        else
                        {
                            Log("tray missing in staging (package had no ArNetAgentTray.exe)");
                        }
                        if (File.Exists(trayIconSrc))
                        {
                            try { File.Copy(trayIconSrc, trayIconDst, overwrite: true); }
                            catch (Exception ex) { Log("tray icon copy: " + ex.Message); }
                        }
                    }
                    // Publisher key refresh is best-effort: locked Program Files ACLs must not
                    // abort binary replace / service restart (that left hosts offline after OTA).
                    if (File.Exists(pemSrc))
                    {
                        try
                        {
                            File.Copy(pemSrc, Path.Combine(installDir, PublisherKeyFile), overwrite: true);
                        }
                        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                        {
                            Log("publisher key ProgramFiles copy: " + ex.Message);
                        }
                        try
                        {
                            var dataDir = Path.Combine(
                                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                                "ArNet", isScan ? "ScanServer" : "Agent");
                            Directory.CreateDirectory(dataDir);
                            File.Copy(pemSrc, Path.Combine(dataDir, PublisherKeyFile), overwrite: true);
                        }
                        catch (Exception ex) { Log("publisher key DataDir copy: " + ex.Message); }
                    }
                    copied = true;
                    Log("binaries replaced" + (File.Exists(trayDst) ? " (incl. tray)" : ""));
                    break;
                }
                catch (Exception ex) when ((ex is IOException or UnauthorizedAccessException) && i < 89)
                {
                    Thread.Sleep(1000);
                }
            }
            if (!copied)
            {
                Log("FAILED: could not replace binaries");
                return 3;
            }

            // Retarget panel URL/pin when the package ships install-defaults.* (panel migration).
            try { ApplyInstallDefaults(stageDir, defaultsUrlSrc, defaultsPinSrc, Log); }
            catch (Exception ex) { Log("install-defaults apply: " + ex.Message); }

            // Ensure SCM will auto-restart on future crashes after this apply.
            if (OperatingSystem.IsWindows())
            {
                RunScRaw($"failure {AgentInfo.ServiceName} reset= 86400 actions= restart/5000/restart/15000/restart/60000");
                RunScRaw($"config {AgentInfo.ServiceName} start= auto");

                var started = false;
                for (var i = 0; i < 15; i++)
                {
                    RunSc("start", AgentInfo.ServiceName);
                    Thread.Sleep(2000);
                    if (ServiceRunning(AgentInfo.ServiceName))
                    {
                        started = true;
                        Log($"service RUNNING after start attempt {i + 1}");
                        break;
                    }
                    Log($"start attempt {i + 1} — not RUNNING yet");
                }

                if (!started && File.Exists(backup))
                {
                    Log("new binary failed to stay running — rolling back to n-1");
                    try
                    {
                        RunSc("stop", AgentInfo.ServiceName);
                        WaitUntilNotRunning(AgentInfo.ServiceName, 60);
                        File.Copy(backup, target, overwrite: true);
                        for (var i = 0; i < 10; i++)
                        {
                            RunSc("start", AgentInfo.ServiceName);
                            Thread.Sleep(2000);
                            if (ServiceRunning(AgentInfo.ServiceName))
                                return 4;
                        }
                        return 5;
                    }
                    catch (Exception ex)
                    {
                        Log(ex.ToString());
                        return 5;
                    }
                }
                if (!started)
                {
                    Log("FAILED: service did not start");
                    return 6;
                }
            }

            try { File.Delete(newExePath); } catch (Exception) { }
            try { if (File.Exists(helperSrc)) File.Delete(helperSrc); } catch (Exception) { }
            try { if (File.Exists(traySrc)) File.Delete(traySrc); } catch (Exception) { }
            try { if (File.Exists(trayIconSrc)) File.Delete(trayIconSrc); } catch (Exception) { }
            // Service start recreates the logon task; re-enable (we /DISABLE during shutdown) and nudge tray.
            if (OperatingSystem.IsWindows() && !isScan && File.Exists(trayDst))
            {
                RunTool("schtasks.exe", "/Change /TN \"ArNetAgentTray\" /ENABLE", 15_000);
                try
                {
                    using var p = Process.Start(new ProcessStartInfo
                    {
                        FileName = "schtasks.exe",
                        Arguments = "/Run /TN \"ArNetAgentTray\"",
                        UseShellExecute = false,
                        CreateNoWindow = true,
                        RedirectStandardOutput = true,
                        RedirectStandardError = true,
                    });
                    p?.WaitForExit(15_000);
                    Log($"tray schtasks run exit={p?.ExitCode}");
                }
                catch (Exception ex) { Log("tray restart: " + ex.Message); }
            }
            AgentInfo.RefreshWindowsServiceDescription();
            Log("apply OK");
            return 0;
        }
        catch (Exception ex)
        {
            Log(ex.ToString());
            return 1;
        }
    }

    private static bool ServiceRunning(string service) =>
        QueryService(service).Contains("RUNNING", StringComparison.OrdinalIgnoreCase);

    private static bool WaitUntilNotRunning(string service, int timeoutSec)
    {
        for (var i = 0; i < timeoutSec; i++)
        {
            var q = QueryService(service);
            if (!q.Contains("RUNNING", StringComparison.OrdinalIgnoreCase)
                && !q.Contains("STOP_PENDING", StringComparison.OrdinalIgnoreCase))
                return true;
            Thread.Sleep(1000);
        }
        return !ServiceRunning(service);
    }

    private static string QueryService(string service)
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
            if (p is null) return "";
            var output = p.StandardOutput.ReadToEnd();
            p.WaitForExit(15_000);
            return output;
        }
        catch { return ""; }
    }

    private static void RunSc(string action, string service) => RunScRaw($"{action} {service}");

    private static void RunScRaw(string arguments)
    {
        try
        {
            using var p = Process.Start(new ProcessStartInfo
            {
                FileName = "sc.exe",
                Arguments = arguments,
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
        // Stage publisher key + tray next to extracted binaries so ApplyUpdate can install them.
        var destDir = Path.GetDirectoryName(destExe);
        if (!string.IsNullOrEmpty(destDir))
        {
            var pem = zip.Entries.FirstOrDefault(e =>
                e.Name.Equals(PublisherKeyFile, StringComparison.OrdinalIgnoreCase) && e.Length > 0);
            if (pem != null)
                pem.ExtractToFile(Path.Combine(destDir, PublisherKeyFile), overwrite: true);

            var tray = zip.Entries.FirstOrDefault(e =>
                e.Name.Equals(TrayExeName, StringComparison.OrdinalIgnoreCase) && e.Length > 0);
            if (tray != null)
                tray.ExtractToFile(Path.Combine(destDir, TrayExeName), overwrite: true);

            var trayIcon = zip.Entries.FirstOrDefault(e =>
                e.Name.Equals(TrayIconName, StringComparison.OrdinalIgnoreCase) && e.Length > 0);
            if (trayIcon != null)
                trayIcon.ExtractToFile(Path.Combine(destDir, TrayIconName), overwrite: true);

            foreach (var name in new[] { "install-defaults.url", "install-defaults.pin" })
            {
                var ent = zip.Entries.FirstOrDefault(e =>
                    e.Name.Equals(name, StringComparison.OrdinalIgnoreCase) && e.Length > 0);
                if (ent != null)
                    ent.ExtractToFile(Path.Combine(destDir, name), overwrite: true);
            }
        }
        return true;
    }

    /// <summary>
    /// When the OTA ZIP ships <c>install-defaults.url</c> / <c>.pin</c>, retarget the agent
    /// panel endpoint (registry + config.json + state.json) so a host migration (e.g. local →
    /// panel.ar-net.info) takes effect on the next service start after ApplyUpdate.
    /// </summary>
    private static void ApplyInstallDefaults(string stageDir, string urlPath, string pinPath, Action<string> log)
    {
        // Prefer staged files; fall back to package.zip if an older extractor skipped them.
        EnsureStagedDefaultsFromPackage(stageDir, log);
        if (!File.Exists(urlPath) && !File.Exists(pinPath)) return;

        string? url = null;
        string? pin = null;
        if (File.Exists(urlPath))
        {
            url = File.ReadAllText(urlPath, Encoding.UTF8).Trim();
            if (url.Length == 0 || !Uri.TryCreate(url, UriKind.Absolute, out var u) || u.Scheme != Uri.UriSchemeHttps)
            {
                log("install-defaults.url invalid — skipped");
                url = null;
            }
        }
        if (File.Exists(pinPath))
        {
            pin = File.ReadAllText(pinPath, Encoding.UTF8).Trim().Replace(":", "", StringComparison.Ordinal).ToLowerInvariant();
            if (pin.Length != 64 || pin.Any(c => !Uri.IsHexDigit(c)))
            {
                log("install-defaults.pin invalid — skipped");
                pin = null;
            }
        }
        if (url is null && pin is null) return;

        if (OperatingSystem.IsWindows())
        {
            try
            {
                using var k = Registry.LocalMachine.CreateSubKey(AgentOptions.RegistryPath, writable: true)
                    ?? throw new InvalidOperationException("cannot open " + AgentOptions.RegistryPath);
                if (url != null) k.SetValue("ServerUrl", url, RegistryValueKind.String);
                if (pin != null) k.SetValue("ServerPin", pin, RegistryValueKind.String);
                log($"registry retarget url={(url ?? "(unchanged)")} pin={(pin is null ? "(unchanged)" : pin[..12] + "…")}");
            }
            catch (Exception ex)
            {
                log("registry retarget failed: " + ex.Message);
            }
        }

        var dataDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "ArNet", "Agent");
        Directory.CreateDirectory(dataDir);

        // config.json (file fallback used by AgentOptions when registry is missing)
        try
        {
            var cfgPath = Path.Combine(dataDir, "config.json");
            Dictionary<string, string> cfg;
            try
            {
                cfg = File.Exists(cfgPath)
                    ? JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(cfgPath))
                      ?? new(StringComparer.OrdinalIgnoreCase)
                    : new(StringComparer.OrdinalIgnoreCase);
            }
            catch { cfg = new(StringComparer.OrdinalIgnoreCase); }
            if (url != null) cfg["server_url"] = url;
            if (pin != null) cfg["server_pin"] = pin;
            File.WriteAllText(cfgPath, JsonSerializer.Serialize(cfg, new JsonSerializerOptions { WriteIndented = true }));
        }
        catch (Exception ex) { log("config.json retarget: " + ex.Message); }

        // state.json ServerUrl so enrollment identity stays aligned with the new panel host
        try
        {
            if (url != null)
            {
                var statePath = Path.Combine(dataDir, "state.json");
                if (File.Exists(statePath))
                {
                    using var doc = JsonDocument.Parse(File.ReadAllText(statePath));
                    var root = doc.RootElement.Clone();
                    using var ms = new MemoryStream();
                    using (var w = new Utf8JsonWriter(ms, new JsonWriterOptions { Indented = true }))
                    {
                        w.WriteStartObject();
                        foreach (var p in root.EnumerateObject())
                        {
                            if (p.NameEquals("server_url"))
                                w.WriteString("server_url", url);
                            else
                                p.WriteTo(w);
                        }
                        if (!root.TryGetProperty("server_url", out _))
                            w.WriteString("server_url", url);
                        w.WriteEndObject();
                    }
                    File.WriteAllText(statePath, Encoding.UTF8.GetString(ms.ToArray()));
                    log("state.json server_url updated");
                }
            }
        }
        catch (Exception ex) { log("state.json retarget: " + ex.Message); }

        // Copy defaults next to the install dir for operators / repair scripts
        try
        {
            var installDir = ResolveInstallDir(ResolveIsScanServer(stageDir, Path.Combine(stageDir, AgentExeName)));
            if (File.Exists(urlPath)) File.Copy(urlPath, Path.Combine(installDir, "install-defaults.url"), overwrite: true);
            if (File.Exists(pinPath)) File.Copy(pinPath, Path.Combine(installDir, "install-defaults.pin"), overwrite: true);
        }
        catch (Exception ex) { log("install-defaults copy: " + ex.Message); }
    }

    private static void EnsureStagedDefaultsFromPackage(string stageDir, Action<string> log)
    {
        if (string.IsNullOrEmpty(stageDir)) return;
        var zipPath = Path.Combine(stageDir, "package.zip");
        if (!File.Exists(zipPath)) return;
        try
        {
            using var zip = ZipFile.OpenRead(zipPath);
            foreach (var name in new[] { "install-defaults.url", "install-defaults.pin" })
            {
                var dest = Path.Combine(stageDir, name);
                if (File.Exists(dest)) continue;
                var ent = zip.Entries.FirstOrDefault(e =>
                    e.Name.Equals(name, StringComparison.OrdinalIgnoreCase) && e.Length > 0);
                if (ent != null)
                {
                    ent.ExtractToFile(dest, overwrite: true);
                    log($"staged {name} from package.zip");
                }
            }
        }
        catch (Exception ex) { log("EnsureStagedDefaultsFromPackage: " + ex.Message); }
    }

    /// <summary>
    /// When an older agent extracted only <c>ArNetAgent.exe</c>, recover tray (+ icon) from
    /// the still-staged <c>package.zip</c> so ApplyUpdate can install them in the same pass.
    /// </summary>
    private static void EnsureStagedTrayFromPackage(string stageDir, Action<string> log)
    {
        if (string.IsNullOrEmpty(stageDir)) return;
        var trayPath = Path.Combine(stageDir, TrayExeName);
        var iconPath = Path.Combine(stageDir, TrayIconName);
        if (File.Exists(trayPath) && File.Exists(iconPath)) return;
        var zipPath = Path.Combine(stageDir, "package.zip");
        if (!File.Exists(zipPath)) return;
        try
        {
            using var zip = ZipFile.OpenRead(zipPath);
            if (!File.Exists(trayPath))
            {
                var tray = zip.Entries.FirstOrDefault(e =>
                    e.Name.Equals(TrayExeName, StringComparison.OrdinalIgnoreCase) && e.Length > 0);
                if (tray != null)
                {
                    tray.ExtractToFile(trayPath, overwrite: true);
                    log($"staged {TrayExeName} from package.zip ({tray.Length} bytes)");
                }
            }
            if (!File.Exists(iconPath))
            {
                var icon = zip.Entries.FirstOrDefault(e =>
                    e.Name.Equals(TrayIconName, StringComparison.OrdinalIgnoreCase) && e.Length > 0);
                if (icon != null)
                {
                    icon.ExtractToFile(iconPath, overwrite: true);
                    log($"staged {TrayIconName} from package.zip");
                }
            }
        }
        catch (Exception ex)
        {
            log("EnsureStagedTrayFromPackage: " + ex.Message);
        }
    }

    /// <summary>
    /// Update shutdown order (required): interactive tray first, then Windows service,
    /// only then binary replace. Tray locks <c>ArNetAgentTray.exe</c> / icon and talks to
    /// the service over the named pipe — stopping the service first leaves the tray running
    /// and file replace fails or the tray respawns against a half-updated tree.
    /// </summary>
    private static void StopTrayThenServiceForUpdate(Action<string> log)
    {
        log("update shutdown: 1) tray → 2) service → 3) replace");
        StopTrayProcesses(log);

        TryKillImage(RemoteHelperExeName);
        WaitUntilProcessGone("ArNetRemoteHelper", 15, log);

        RunSc("stop", AgentInfo.ServiceName);
        if (!WaitUntilNotRunning(AgentInfo.ServiceName, 90))
            log("WARNING: service still RUNNING after stop — will retry replace");

        // Service stop can race a late tray reconnect; clear tray again before file replace.
        StopTrayProcesses(log);
    }

    private static void StopTrayProcesses(Action<string> log)
    {
        // End + disable logon task so schtasks cannot relaunch tray while we stop the service.
        RunTool("schtasks.exe", "/End /TN \"ArNetAgentTray\"", 15_000);
        RunTool("schtasks.exe", "/Change /TN \"ArNetAgentTray\" /DISABLE", 15_000);
        TryKillImage(TrayExeName);
        if (!WaitUntilProcessGone("ArNetAgentTray", 30, log))
        {
            TryKillImage(TrayExeName);
            WaitUntilProcessGone("ArNetAgentTray", 15, log);
        }
    }

    private static void TryKillTray() => TryKillImage(TrayExeName);

    private static void TryKillRemoteHelper() => TryKillImage(RemoteHelperExeName);

    private static void TryKillImage(string imageName)
    {
        try
        {
            using var p = Process.Start(new ProcessStartInfo
            {
                FileName = "taskkill.exe",
                Arguments = $"/IM {imageName} /F",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            });
            p?.WaitForExit(10_000);
        }
        catch { /* best-effort */ }
    }

    private static bool WaitUntilProcessGone(string processName, int timeoutSec, Action<string> log)
    {
        for (var i = 0; i < timeoutSec; i++)
        {
            try
            {
                if (Process.GetProcessesByName(processName).Length == 0)
                    return true;
            }
            catch { return true; }
            Thread.Sleep(1000);
        }
        try
        {
            var n = Process.GetProcessesByName(processName).Length;
            if (n > 0)
            {
                log($"WARNING: {processName} still running ({n}) after {timeoutSec}s");
                return false;
            }
        }
        catch { /* ignore */ }
        return true;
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

    /// <summary>
    /// Looks up the publisher trust anchor independently of the OTA staging directory.
    /// Older hosts may have the key only under Program Files while staging falls back to ProgramData.
    /// </summary>
    internal static string? ResolvePublisherKeyPath(string dataDir)
    {
        foreach (var dir in PublisherKeySearchDirs(dataDir))
        {
            var path = Path.Combine(dir, PublisherKeyFile);
            try
            {
                // File.Exists can be true while OpenRead fails (AgentProtect / tight ACL on Program Files).
                if (!File.Exists(path)) continue;
                using var fs = File.OpenRead(path);
                if (fs.Length == 0) continue;
                return path;
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
            {
                continue;
            }
        }
        return null;
    }

    private static IEnumerable<string> PublisherKeySearchDirs(string dataDir)
    {
        // Prefer ProgramData (usually readable by SYSTEM) before Program Files (may be AgentProtect-locked).
        if (!string.IsNullOrEmpty(dataDir))
            yield return dataDir;
        if (OperatingSystem.IsWindows())
        {
            var pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            if (!string.IsNullOrEmpty(pf))
            {
                yield return Path.Combine(pf, "ArNet", "Agent");
                yield return Path.Combine(pf, "ArNet", "ScanServer");
            }
            var pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
            if (!string.IsNullOrEmpty(pf86))
            {
                yield return Path.Combine(pf86, "ArNet", "Agent");
                yield return Path.Combine(pf86, "ArNet", "ScanServer");
            }
        }
        var exeDir = Path.GetDirectoryName(Environment.ProcessPath);
        if (!string.IsNullOrEmpty(exeDir))
            yield return exeDir;
    }

    /// <summary>True when this host is a Scan Server (path, registry, or agent-role.txt in package).</summary>
    private static bool ResolveIsScanServer(string stageDir, string stagedExe)
    {
        if (string.Equals(AgentInfo.ServiceName, AgentInfo.ScanServerServiceName, StringComparison.OrdinalIgnoreCase))
            return true;
        if (AgentInfo.ResolveServiceName() == AgentInfo.ScanServerServiceName)
            return true;
        try
        {
            var roleFile = Path.Combine(stageDir ?? "", "agent-role.txt");
            if (File.Exists(roleFile)
                && File.ReadAllText(roleFile).Trim().Equals(AgentOptions.RoleScanServer, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        catch { /* ignore */ }
        try
        {
            var zipPath = Path.Combine(stageDir ?? "", "package.zip");
            if (File.Exists(zipPath))
            {
                using var zip = ZipFile.OpenRead(zipPath);
                var ent = zip.Entries.FirstOrDefault(e =>
                    e.Name.Equals("agent-role.txt", StringComparison.OrdinalIgnoreCase) && e.Length > 0);
                if (ent != null)
                {
                    using var sr = new StreamReader(ent.Open());
                    if (sr.ReadToEnd().Trim().Equals(AgentOptions.RoleScanServer, StringComparison.OrdinalIgnoreCase))
                        return true;
                }
            }
        }
        catch { /* ignore */ }
        if (OperatingSystem.IsWindows())
        {
            try
            {
                using var k = Registry.LocalMachine.OpenSubKey(AgentOptions.ScanServerRegistryPath);
                var role = k?.GetValue("AgentRole") as string;
                if (string.Equals(role, AgentOptions.RoleScanServer, StringComparison.OrdinalIgnoreCase))
                {
                    var scanExe = Path.Combine(ResolveInstallDir(true), AgentExeName);
                    var agentExe = Path.Combine(ResolveInstallDir(false), AgentExeName);
                    // Prefer scan when ScanServer is the live install (Agent exe missing or only a stray staging tree).
                    if (File.Exists(scanExe) && !File.Exists(agentExe))
                        return true;
                    if (File.Exists(scanExe) && stagedExe != null
                        && stagedExe.Contains($"{Path.DirectorySeparatorChar}ScanServer{Path.DirectorySeparatorChar}", StringComparison.OrdinalIgnoreCase))
                        return true;
                    if (File.Exists(scanExe) && !ServiceRunning(AgentInfo.EndpointServiceName)
                        && (ServiceRunning(AgentInfo.ScanServerServiceName) || QueryService(AgentInfo.ScanServerServiceName).Length > 0))
                        return true;
                }
            }
            catch { /* ignore */ }
        }
        return false;
    }

    private static string ResolveInstallDir(bool scanServer)
    {
        var leaf = scanServer ? "ScanServer" : "Agent";
        return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "ArNet", leaf);
    }

    /// <summary>Copy publisher key from a verified ZIP into Program Files and ProgramData.</summary>
    private static void InstallPublisherKeyFromPackage(string zipPath, string dataDir, ILogger log)
    {
        using var zip = ZipFile.OpenRead(zipPath);
        var pem = zip.Entries.FirstOrDefault(e =>
            e.Name.Equals(PublisherKeyFile, StringComparison.OrdinalIgnoreCase) && e.Length > 0);
        if (pem is null) return;

        var tmp = Path.Combine(Path.GetTempPath(), "arnet-publisher-" + Guid.NewGuid().ToString("N") + ".pem");
        try
        {
            pem.ExtractToFile(tmp, overwrite: true);
            foreach (var dir in PublisherKeySearchDirs(dataDir).Distinct(StringComparer.OrdinalIgnoreCase))
            {
                try
                {
                    Directory.CreateDirectory(dir);
                    File.Copy(tmp, Path.Combine(dir, PublisherKeyFile), overwrite: true);
                }
                catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
                {
                    log.LogDebug(ex, "Skip publisher key install under {Dir}", dir);
                }
            }
        }
        finally
        {
            try { File.Delete(tmp); } catch { /* best-effort */ }
        }
    }

    /// <summary>OTA staging dir on Windows (SYSTEM/service); falls back to <paramref name="dataDir"/> when not writable (tests/dev).</summary>
    private static string ResolveTrustDir(string dataDir, bool scanServer = false)
    {
        if (!OperatingSystem.IsWindows()) return dataDir;
        var install = ResolveInstallDir(scanServer);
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
