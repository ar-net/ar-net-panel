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
        try { list.AddRange(FromThunderbird(account)); } catch (Exception ex) { log.LogDebug(ex, "Thunderbird scan skipped"); }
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

    /// <summary>Headers from Thunderbird profile .eml drops and recent Sent mbox tails.</summary>
    private static IEnumerable<ActivityEmailDto> FromThunderbird(string account)
    {
        var profiles = new List<string>();
        try
        {
            var users = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Users");
            if (Directory.Exists(users))
            {
                foreach (var userDir in Directory.EnumerateDirectories(users))
                {
                    var name = Path.GetFileName(userDir);
                    if (name is "Public" or "Default" or "Default User" or "All Users") continue;
                    var root = Path.Combine(userDir, @"AppData\Roaming\Thunderbird\Profiles");
                    if (!Directory.Exists(root)) continue;
                    foreach (var p in Directory.EnumerateDirectories(root))
                        profiles.Add(p);
                }
            }
        }
        catch { /* ignore */ }

        foreach (var profile in profiles.Take(6))
        {
            foreach (var sub in new[] { "Mail", "ImapMail" })
            {
                var mailRoot = Path.Combine(profile, sub);
                if (!Directory.Exists(mailRoot)) continue;
                IEnumerable<string> files;
                try
                {
                    files = Directory.EnumerateFiles(mailRoot, "*.eml", SearchOption.AllDirectories).Take(25);
                }
                catch { continue; }
                foreach (var f in files)
                {
                    FileInfo fi;
                    try { fi = new FileInfo(f); } catch { continue; }
                    if (fi.Length is < 20 or > 2_000_000) continue;
                    if (fi.LastWriteTimeUtc < DateTime.UtcNow.AddDays(-3)) continue;
                    var key = "tb|" + fi.FullName + "|" + fi.Length + "|" + fi.LastWriteTimeUtc.Ticks;
                    if (!Seen.Add(key)) continue;
                    string text;
                    try { text = File.ReadAllText(f, Encoding.UTF8); }
                    catch { continue; }
                    var dto = ParseHeaders(text, account, fi.LastWriteTimeUtc);
                    if (dto != null) yield return dto;
                }

                // Sent / Sent Mail mbox (no extension): read last ~400 KB for recent headers.
                IEnumerable<string> mboxes;
                try
                {
                    mboxes = Directory.EnumerateFiles(mailRoot, "*", SearchOption.AllDirectories)
                        .Where(p =>
                        {
                            var n = Path.GetFileName(p);
                            return n.Equals("Sent", StringComparison.OrdinalIgnoreCase)
                                || n.Equals("Sent Mail", StringComparison.OrdinalIgnoreCase)
                                || n.StartsWith("Sent-", StringComparison.OrdinalIgnoreCase);
                        })
                        .Take(4);
                }
                catch { continue; }
                foreach (var mb in mboxes)
                {
                    foreach (var dto in ParseMboxTail(mb, account))
                        yield return dto;
                }
            }
        }
    }

    private static IEnumerable<ActivityEmailDto> ParseMboxTail(string path, string account)
    {
        FileInfo fi;
        try { fi = new FileInfo(path); } catch { yield break; }
        if (!fi.Exists || fi.Length < 40 || fi.Length > 80_000_000) yield break;
        if (fi.LastWriteTimeUtc < DateTime.UtcNow.AddDays(-3)) yield break;
        var key = "tbmbox|" + fi.FullName + "|" + fi.Length + "|" + fi.LastWriteTimeUtc.Ticks;
        if (!Seen.Add(key)) yield break;

        string chunk;
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            var take = (int)Math.Min(fi.Length, 400_000);
            fs.Seek(-take, SeekOrigin.End);
            var buf = new byte[take];
            var n = fs.Read(buf, 0, take);
            chunk = Encoding.UTF8.GetString(buf, 0, n);
        }
        catch { yield break; }

        var parts = Regex.Split(chunk, @"(?m)^From ");
        var got = 0;
        for (var i = parts.Length - 1; i >= 0 && got < 8; i--)
        {
            var part = parts[i];
            if (part.Length < 20) continue;
            var headerEnd = part.IndexOf("\r\n\r\n", StringComparison.Ordinal);
            if (headerEnd < 0) headerEnd = part.IndexOf("\n\n", StringComparison.Ordinal);
            var headers = headerEnd > 0 ? part[..headerEnd] : part[..Math.Min(part.Length, 4000)];
            var dto = ParseHeaders(headers, account, fi.LastWriteTimeUtc);
            if (dto == null) continue;
            dto.Direction = "out";
            got++;
            yield return dto;
        }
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
