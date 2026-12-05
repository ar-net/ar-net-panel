using System.Runtime.Versioning;
using System.Text;
using System.Text.RegularExpressions;

namespace ArNet.Agent.Activity;

/// <summary>
/// Collects email header metadata (From/To/Subject) from .eml drops and Outlook COM when available.
/// </summary>
[SupportedOSPlatform("windows")]
public static class EmailHeaderSampler
{
    private static readonly HashSet<string> Seen = new(StringComparer.OrdinalIgnoreCase);

    public static List<ActivityEmailDto> Sample(string account, ILogger log)
    {
        var list = new List<ActivityEmailDto>();
        try { list.AddRange(FromEmlFiles(account)); } catch (Exception ex) { log.LogDebug(ex, "EML scan skipped"); }
        try { list.AddRange(FromOutlookCom(account)); } catch (Exception ex) { log.LogDebug(ex, "Outlook COM skipped"); }
        if (Seen.Count > 4000) Seen.Clear();
        return list.Take(40).ToList();
    }

    private static IEnumerable<ActivityEmailDto> FromEmlFiles(string account)
    {
        var roots = new List<string>();
        try
        {
            var users = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "..");
            foreach (var dir in Directory.EnumerateDirectories(Path.GetFullPath(users)))
            {
                var name = Path.GetFileName(dir);
                if (name is "Public" or "Default" or "Default User" or "All Users") continue;
                roots.Add(Path.Combine(dir, "Documents"));
                roots.Add(Path.Combine(dir, "Downloads"));
                roots.Add(Path.Combine(dir, "AppData", "Local", "Temp"));
            }
        }
        catch { /* ignore */ }

        foreach (var root in roots.Where(Directory.Exists))
        {
            IEnumerable<string> files;
            try { files = Directory.EnumerateFiles(root, "*.eml", SearchOption.TopDirectoryOnly).Take(20); }
            catch { continue; }
            foreach (var f in files)
            {
                FileInfo fi;
                try { fi = new FileInfo(f); } catch { continue; }
                if (fi.Length is < 20 or > 2_000_000) continue;
                if (fi.LastWriteTimeUtc < DateTime.UtcNow.AddDays(-2)) continue;
                var key = fi.FullName + "|" + fi.Length + "|" + fi.LastWriteTimeUtc.Ticks;
                if (!Seen.Add(key)) continue;
                string text;
                try { text = File.ReadAllText(f, Encoding.UTF8); }
                catch { continue; }
                var dto = ParseHeaders(text, account, fi.LastWriteTimeUtc);
                if (dto != null) yield return dto;
            }
        }
    }

    private static IEnumerable<ActivityEmailDto> FromOutlookCom(string account)
    {
        Type? t;
        try { t = Type.GetTypeFromProgID("Outlook.Application"); }
        catch { yield break; }
        if (t is null) yield break;
        object? app = null;
        try
        {
            app = Activator.CreateInstance(t);
            if (app is null) yield break;
            dynamic dapp = app;
            var ns = dapp.GetNamespace("MAPI");
            var sent = ns.GetDefaultFolder(5); // olFolderSentMail
            var items = sent.Items;
            items.Sort("[SentOn]", true);
            var n = Math.Min(15, (int)items.Count);
            for (var i = 1; i <= n; i++)
            {
                dynamic mail = items[i];
                string mid = "";
                try { mid = (string)(mail.EntryID ?? ""); } catch { /* ignore */ }
                if (string.IsNullOrEmpty(mid)) mid = i + "|" + (string)(mail.Subject ?? "");
                if (!Seen.Add("ol|" + mid)) continue;
                DateTime when = DateTime.UtcNow;
                try { when = ((DateTime)mail.SentOn).ToUniversalTime(); } catch { /* ignore */ }
                if (when < DateTime.UtcNow.AddDays(-2)) continue;
                yield return new ActivityEmailDto
                {
                    ObservedAt = when.ToString("o"),
                    Account = account ?? "",
                    Direction = "out",
                    MailFrom = Trunc((string)(mail.SenderEmailAddress ?? mail.SenderName ?? ""), 200),
                    MailTo = Trunc((string)(mail.To ?? ""), 400),
                    Subject = Trunc((string)(mail.Subject ?? ""), 300),
                    MessageId = Trunc(mid, 200),
                };
            }
        }
        finally
        {
            if (app != null) try { MarshalRelease(app); } catch { /* ignore */ }
        }
    }

    private static void MarshalRelease(object o)
    {
        try { System.Runtime.InteropServices.Marshal.FinalReleaseComObject(o); } catch { /* ignore */ }
    }

    private static ActivityEmailDto? ParseHeaders(string text, string account, DateTime when)
    {
        string H(string name)
        {
            var m = Regex.Match(text, @"^" + Regex.Escape(name) + @":\s*(.+)$", RegexOptions.Multiline | RegexOptions.IgnoreCase);
            return m.Success ? m.Groups[1].Value.Trim() : "";
        }
        var subj = H("Subject");
        var from = H("From");
        var to = H("To");
        var mid = H("Message-ID");
        if (string.IsNullOrEmpty(subj) && string.IsNullOrEmpty(from)) return null;
        return new ActivityEmailDto
        {
            ObservedAt = when.ToUniversalTime().ToString("o"),
            Account = account ?? "",
            Direction = "out",
            MailFrom = Trunc(from, 200),
            MailTo = Trunc(to, 400),
            Subject = Trunc(subj, 300),
            MessageId = Trunc(mid, 200),
        };
    }

    private static string Trunc(string s, int n)
    {
        s = (s ?? "").Trim();
        return s.Length <= n ? s : s[..n];
    }
}
