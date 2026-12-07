using System.Diagnostics;
using System.Runtime.Versioning;
using System.Text.Json;

namespace ArNet.Agent.Commands;

/// <summary>HelpDesk process manager: list and kill processes on the agent host.</summary>
[SupportedOSPlatform("windows")]
public static class ProcessOps
{
    public static (bool ok, string msg, List<Dictionary<string, object?>> processes) List(JsonElement payload)
    {
        var max = 200;
        if (payload.ValueKind == JsonValueKind.Object && payload.TryGetProperty("max", out var m) && m.TryGetInt32(out var mv) && mv > 0)
            max = Math.Min(mv, 2000);
        var filter = payload.ValueKind == JsonValueKind.Object && payload.TryGetProperty("name_contains", out var nc)
            ? (nc.GetString() ?? "").Trim()
            : "";
        var list = new List<Dictionary<string, object?>>();
        try
        {
            foreach (var p in Process.GetProcesses())
            {
                try
                {
                    var name = p.ProcessName ?? "";
                    if (filter.Length > 0 && name.IndexOf(filter, StringComparison.OrdinalIgnoreCase) < 0)
                        continue;
                    long ws = 0;
                    try { ws = p.WorkingSet64; } catch { /* access */ }
                    list.Add(new Dictionary<string, object?>
                    {
                        ["pid"] = p.Id,
                        ["name"] = name,
                        ["memory_bytes"] = ws,
                        ["session_id"] = SafeSessionId(p),
                    });
                }
                catch
                {
                    // skip inaccessible process
                }
                finally
                {
                    try { p.Dispose(); } catch { /* ignore */ }
                }
                if (list.Count >= max) break;
            }
            list.Sort((a, b) => string.CompareOrdinal(
                Convert.ToString(a["name"]), Convert.ToString(b["name"])));
            return (true, $"listed {list.Count}", list);
        }
        catch (Exception ex)
        {
            return (false, ex.Message, list);
        }
    }

    public static (bool ok, string msg) Kill(JsonElement payload)
    {
        if (payload.ValueKind != JsonValueKind.Object)
            return (false, "payload required");
        var pid = 0;
        if (payload.TryGetProperty("pid", out var pEl))
        {
            if (pEl.TryGetInt32(out var pi)) pid = pi;
            else if (pEl.ValueKind == JsonValueKind.Number) pid = (int)pEl.GetInt64();
        }
        if (pid <= 0)
            return (false, "pid required");
        // Refuse killing critical/system-ish PIDs.
        if (pid is 0 or 4)
            return (false, "refusing to kill system process");
        try
        {
            using var proc = Process.GetProcessById(pid);
            var name = proc.ProcessName ?? "";
            if (IsProtected(name))
                return (false, $"refusing to kill protected process '{name}'");
            proc.Kill(entireProcessTree: false);
            return (true, $"killed pid={pid} name={name}");
        }
        catch (ArgumentException)
        {
            return (false, $"process {pid} not found");
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }
    }

    static int SafeSessionId(Process p)
    {
        try { return p.SessionId; } catch { return -1; }
    }

    static bool IsProtected(string name)
    {
        var n = name.ToLowerInvariant();
        return n is "csrss" or "smss" or "wininit" or "services" or "lsass"
            or "winlogon" or "system" or "svchost" or "arnet.agent" or "arnetagent";
    }
}
