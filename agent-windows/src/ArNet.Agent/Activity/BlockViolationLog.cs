using System.Collections.Concurrent;

namespace ArNet.Agent.Activity;

/// <summary>In-memory queue of Axence-style block violations (WWW / app / file) pending activity upload.</summary>
internal static class BlockViolationLog
{
    private static readonly ConcurrentQueue<BlockViolationDto> Q = new();
    private const int MaxQueued = 2_000;

    public static int Pending => Q.Count;

    public static void Record(string kind, string target, string detail = "", string url = "", string account = "")
    {
        kind = (kind ?? "").Trim().ToLowerInvariant();
        if (kind is not ("website" or "app" or "file_ext" or "usb")) return;
        target = Trunc((target ?? "").Trim(), 253);
        if (target.Length == 0) return;
        while (Q.Count >= MaxQueued && Q.TryDequeue(out _)) { /* drop oldest */ }
        Q.Enqueue(new BlockViolationDto
        {
            ObservedAt = DateTimeOffset.UtcNow.ToString("o"),
            Kind = kind,
            Target = target,
            Detail = Trunc(detail ?? "", 400),
            Url = Trunc(url ?? "", 500),
            Account = Trunc(account ?? "", 120),
            Count = 1,
        });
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
