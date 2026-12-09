using System.Collections.Concurrent;
using System.Runtime.Versioning;

namespace ArNet.Agent.Activity;

/// <summary>In-memory queue of panel-style block violations (WWW / app / file) pending activity upload.</summary>
internal static class BlockViolationLog
{
    private static readonly ConcurrentQueue<BlockViolationDto> Q = new();
    private const int MaxQueued = 2_000;
    private static string _hintAccount = "";

    public static int Pending => Q.Count;

    /// <summary>Activity sampler refreshes this each tick so TCP/IP / proxy blocks get DOMAIN\user.</summary>
    public static void SetHintAccount(string account)
    {
        _hintAccount = Trunc((account ?? "").Trim(), 120);
    }

    public static void Record(string kind, string target, string detail = "", string url = "", string account = "")
    {
        kind = (kind ?? "").Trim().ToLowerInvariant();
        if (kind is not ("website" or "app" or "file_ext" or "usb")) return;
        target = Trunc((target ?? "").Trim(), 253);
        if (target.Length == 0) return;
        account = Trunc((account ?? "").Trim(), 120);
        if (account.Length == 0) account = _hintAccount;
        if (account.Length == 0) account = ResolveConsoleAccount();
        url = Trunc((url ?? "").Trim(), 500);
        // TCP/IP ALE blocks only see the hostname (no HTTP path) — still show a usable URL.
        if (url.Length == 0 && kind == "website")
            url = Trunc("https://" + target + "/", 500);
        while (Q.Count >= MaxQueued && Q.TryDequeue(out _)) { /* drop oldest */ }
        Q.Enqueue(new BlockViolationDto
        {
            ObservedAt = DateTimeOffset.UtcNow.ToString("o"),
            Kind = kind,
            Target = target,
            Detail = Trunc(detail ?? "", 400),
            Url = url,
            Account = account,
            Count = 1,
        });
    }

    [SupportedOSPlatform("windows")]
    private static string ResolveConsoleAccount()
    {
        try
        {
            var (_, user) = WtsHelper.ActiveConsoleUser();
            return Trunc((user ?? "").Trim(), 120);
        }
        catch
        {
            return "";
        }
    }

    public static List<BlockViolationDto> Drain(int max = 500)
    {
        var list = new List<BlockViolationDto>(Math.Min(max, Q.Count));
        while (list.Count < max && Q.TryDequeue(out var item))
            list.Add(item);
        return list;
    }

    private static string Trunc(string s, int n) => s.Length <= n ? s : s[..n];
}

public sealed class BlockViolationDto
{
    public string ObservedAt { get; set; } = "";
    public string Kind { get; set; } = ""; // website | app | file_ext | usb
    public string Target { get; set; } = "";
    public string Detail { get; set; } = "";
    public string Url { get; set; } = "";
    public string Account { get; set; } = "";
    public int Count { get; set; } = 1;
}
