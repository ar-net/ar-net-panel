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
            try { searcher.Online = true; } catch { /* older WUA */ }

            // Broad criteria first (software + drivers, non-hidden). Type='Software' alone often
            // misses cumulative updates already staged or returns an empty local cache.
            const string criteria = "IsInstalled=0 and IsHidden=0";
            dynamic result = searcher.Search(criteria);
            int resultCode = SafeInt(() => (int)result.ResultCode, -1);
            // orcSucceeded=2, orcSucceededWithErrors=3
            if (resultCode >= 0 && resultCode != 2 && resultCode != 3)
            {
                return (false,
                    $"WUA Search ResultCode={resultCode} (oczekiwano 2/3), kryteria={criteria}",
                    new Dictionary<string, object?>
                    {
                        ["count"] = 0,
                        ["updates"] = new List<Dictionary<string, object?>>(),
                        ["result_code"] = resultCode,
                        ["criteria"] = criteria,
                        ["online"] = true,
                    });
            }

            var list = CollectUpdates(result, max: 200);

            // If still empty, retry against Windows Update directly (bypass empty WSUS approval set).
            string service = "default";
            if (list.Count == 0)
            {
                try
                {
                    // 2 = ssWindowsUpdate (Microsoft Update / WU online)
                    searcher.ServerSelection = 2;
                    service = "windows_update";
                    dynamic result2 = searcher.Search(criteria);
                    int code2 = SafeInt(() => (int)result2.ResultCode, -1);
                    if (code2 == -1 || code2 == 2 || code2 == 3)
                        list = CollectUpdates(result2, max: 200);
                    resultCode = code2 >= 0 ? code2 : resultCode;
                }
                catch
                {
                    service = "default(fallback_failed)";
                }
            }

            return (true,
                $"znaleziono {list.Count} aktualizacji (online, {service}, ResultCode={resultCode})",
                new Dictionary<string, object?>
                {
                    ["updates"] = list,
                    ["count"] = list.Count,
                    ["result_code"] = resultCode,
                    ["criteria"] = criteria,
                    ["online"] = true,
                    ["service"] = service,
                });
        }
        catch (Exception ex)
        {
            return (false, ex.Message, null);
        }
    }

    [SupportedOSPlatform("windows")]
    private static List<Dictionary<string, object?>> CollectUpdates(dynamic result, int max)
    {
        var list = new List<Dictionary<string, object?>>();
        int count = SafeInt(() => (int)result.Updates.Count, 0);
        for (int i = 0; i < count; i++)
        {
            dynamic u = result.Updates.Item(i);
            string kb = "";
            try
            {
                if (u.KBArticleIDs != null && u.KBArticleIDs.Count > 0)
                    kb = "KB" + u.KBArticleIDs.Item(0).ToString();
            }
            catch { /* ignore */ }

            string title = SafeString(() => (string)u.Title, "");
            string severity = SafeString(() =>
            {
                object? s = u.MsrcSeverity;
                return s?.ToString() ?? "";
            }, "");
            string classification = "";
            try
            {
                if (u.Categories != null && u.Categories.Count > 0)
                    classification = SafeString(() => (string)u.Categories.Item(0).Name, "");
            }
            catch { /* ignore */ }

            bool reboot = false;
            try { reboot = (bool)u.RebootRequired; } catch { /* ignore */ }

            list.Add(new Dictionary<string, object?>
            {
                ["title"] = title,
                ["kb"] = kb,
                ["severity"] = severity,
                ["classification"] = classification,
                ["reboot_required"] = reboot,
            });
            if (list.Count >= max) break;
        }
        return list;
    }

    private static string SafeString(Func<string> f, string fallback)
    {
        try { return f() ?? fallback; }
        catch { return fallback; }
    }

    private static int SafeInt(Func<int> f, int fallback)
    {
        try { return f(); }
        catch { return fallback; }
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
            try { searcher.Online = true; } catch { /* ignore */ }
            dynamic result = searcher.Search("IsInstalled=0 and IsHidden=0");
            Type? collType = Type.GetTypeFromProgID("Microsoft.Update.UpdateColl");
            dynamic toInstall = Activator.CreateInstance(collType!)!;
            int matched = 0;
            var installedKbs = new List<string>();
            int count = SafeInt(() => (int)result.Updates.Count, 0);
            for (int i = 0; i < count; i++)
            {
                dynamic u = result.Updates.Item(i);
                string kb = "";
                try
                {
                    if (u.KBArticleIDs != null && u.KBArticleIDs.Count > 0)
                        kb = "KB" + u.KBArticleIDs.Item(0).ToString();
                }
                catch { /* ignore */ }
                string title = SafeString(() => (string)u.Title, "");
                if (!string.IsNullOrEmpty(filter) &&
                    kb.IndexOf(filter, StringComparison.OrdinalIgnoreCase) < 0 &&
                    title.IndexOf(filter, StringComparison.OrdinalIgnoreCase) < 0)
                    continue;
                try { if (!(bool)u.EulaAccepted) u.AcceptEula(); } catch { /* ignore */ }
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
            return (code == 2 || code == 3, // orcSucceeded / orcSucceededWithErrors
                $"zainstalowano {matched}, result_code={code}, reboot_required={reboot}, reboot_scheduled={reboot && allowReboot}",
                new Dictionary<string, object?> { ["installed"] = matched, ["installed_kbs"] = installedKbs, ["result_code"] = code, ["reboot_required"] = reboot });
        }
        catch (Exception ex)
        {
            return (false, ex.Message, null);
        }
    }
}
