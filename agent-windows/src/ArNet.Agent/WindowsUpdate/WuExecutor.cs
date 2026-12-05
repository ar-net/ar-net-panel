using System.Runtime.Versioning;
using System.Text.Json;

namespace ArNet.Agent.WindowsUpdate;

/// <summary>
/// Windows Update Agent (WUA) scan/install via COM. On non-Windows returns a clear failure.
/// </summary>
public static class WuExecutor
{
    public static Task<(bool ok, string log, Dictionary<string, object?>? details)> ScanAsync(CancellationToken ct)
    {
        if (!OperatingSystem.IsWindows())
            return Task.FromResult<(bool, string, Dictionary<string, object?>?)>((false, "wu_scan wymaga Windows", null));
        return Task.Run(() => ScanWindows(ct), ct);
    }

    public static Task<(bool ok, string log, Dictionary<string, object?>? details)> InstallAsync(JsonElement payload, CancellationToken ct)
    {
        if (!OperatingSystem.IsWindows())
            return Task.FromResult<(bool, string, Dictionary<string, object?>?)>((false, "wu_install wymaga Windows", null));
        return Task.Run(() => InstallWindows(payload, ct), ct);
    }

    [SupportedOSPlatform("windows")]
    private static (bool ok, string log, Dictionary<string, object?>? details) ScanWindows(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        try
        {
            Type? t = Type.GetTypeFromProgID("Microsoft.Update.Session");
            if (t is null) return (false, "Microsoft.Update.Session niedostępny", null);
            dynamic session = Activator.CreateInstance(t)!;
            dynamic searcher = session.CreateUpdateSearcher();
            dynamic result = searcher.Search("IsInstalled=0 and Type='Software'");
            var list = new List<Dictionary<string, object?>>();
            for (int i = 0; i < (int)result.Updates.Count; i++)
            {
                dynamic u = result.Updates.Item(i);
                string kb = "";
                try
                {
                    if (u.KBArticleIDs != null && u.KBArticleIDs.Count > 0)
                        kb = "KB" + u.KBArticleIDs.Item(0).ToString();
                }
                catch { /* ignore */ }
                bool reboot = false;
                try { reboot = (bool)u.RebootRequired; } catch { /* ignore */ }
                list.Add(new Dictionary<string, object?>
                {
                    ["title"] = (string)u.Title,
                    ["kb"] = kb,
                    ["severity"] = (string)u.MsrcSeverity,
                    ["reboot_required"] = reboot,
                });
                if (list.Count >= 200) break;
            }
            return (true, $"znaleziono {list.Count} aktualizacji", new Dictionary<string, object?> { ["updates"] = list, ["count"] = list.Count });
        }
        catch (Exception ex)
        {
            return (false, ex.Message, null);
        }
    }

    [SupportedOSPlatform("windows")]
    private static (bool ok, string log, Dictionary<string, object?>? details) InstallWindows(JsonElement payload, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var filter = payload.TryGetProperty("kb_filter", out var kf) ? kf.GetString() ?? "" : "";
        var allowReboot = payload.TryGetProperty("allow_reboot", out var ar) && ar.ValueKind == JsonValueKind.True;
        try
        {
            Type? t = Type.GetTypeFromProgID("Microsoft.Update.Session");
            if (t is null) return (false, "Microsoft.Update.Session niedostępny", null);
            dynamic session = Activator.CreateInstance(t)!;
            dynamic searcher = session.CreateUpdateSearcher();
            dynamic result = searcher.Search("IsInstalled=0 and Type='Software'");
            Type? collType = Type.GetTypeFromProgID("Microsoft.Update.UpdateColl");
            dynamic toInstall = Activator.CreateInstance(collType!)!;
            int matched = 0;
            var installedKbs = new List<string>();
            for (int i = 0; i < (int)result.Updates.Count; i++)
            {
                dynamic u = result.Updates.Item(i);
                string kb = "";
                try
                {
                    if (u.KBArticleIDs != null && u.KBArticleIDs.Count > 0)
                        kb = "KB" + u.KBArticleIDs.Item(0).ToString();
                }
                catch { /* ignore */ }
                if (!string.IsNullOrEmpty(filter) &&
                    kb.IndexOf(filter, StringComparison.OrdinalIgnoreCase) < 0 &&
                    ((string)u.Title).IndexOf(filter, StringComparison.OrdinalIgnoreCase) < 0)
                    continue;
                if (!(bool)u.EulaAccepted) u.AcceptEula();
                toInstall.Add(u);
                if (!string.IsNullOrEmpty(kb)) installedKbs.Add(kb);
                matched++;
                if (matched >= 50) break;
            }
            if (matched == 0)
                return (true, "brak pasujących aktualizacji do instalacji", new Dictionary<string, object?> { ["installed"] = 0, ["installed_kbs"] = installedKbs });

            dynamic installer = session.CreateUpdateInstaller();
            installer.Updates = toInstall;
            installer.AllowSourcePrompts = false;
            dynamic installResult = installer.Install();
            var reboot = (bool)installResult.RebootRequired;
            var code = (int)installResult.ResultCode;
            if (reboot && allowReboot)
            {
                try
                {
                    System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
                    {
                        FileName = "shutdown.exe",
                        Arguments = "/r /t 120 /c \"Ar-Net: restart po aktualizacjach Windows\"",
                        UseShellExecute = false,
                        CreateNoWindow = true,
                    });
                }
                catch { /* best effort */ }
            }
            return (code is 2 or 3, // orcSucceeded / orcSucceededWithErrors
                $"zainstalowano {matched}, result_code={code}, reboot_required={reboot}, reboot_scheduled={reboot && allowReboot}",
                new Dictionary<string, object?> { ["installed"] = matched, ["installed_kbs"] = installedKbs, ["result_code"] = code, ["reboot_required"] = reboot });
        }
        catch (Exception ex)
        {
            return (false, ex.Message, null);
        }
    }
}
