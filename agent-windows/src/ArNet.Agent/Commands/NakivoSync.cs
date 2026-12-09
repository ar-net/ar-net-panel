using System.Net.Http;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

namespace ArNet.Agent.Commands;

/// <summary>
/// Read-only Nakivo Director sync from LAN (Scan Server / probe).
/// Logs in via JSON-RPC POST /c/router and returns job statuses — no PATCH/restore.
/// </summary>
public static class NakivoSync
{
    public static async Task<(bool ok, string log, Dictionary<string, object?>? details)> RunAsync(JsonElement payload, CancellationToken ct)
    {
        var baseUrl = GetStr(payload, "base_url").TrimEnd('/');
        var user = GetStr(payload, "username");
        var pass = GetStr(payload, "password");
        var fp = NormalizeFingerprint(GetStr(payload, "tls_fingerprint"));
        if (string.IsNullOrWhiteSpace(baseUrl) || !baseUrl.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            return (false, "nakivo_sync: base_url must be https://…", null);
        if (string.IsNullOrWhiteSpace(user) || string.IsNullOrWhiteSpace(pass))
            return (false, "nakivo_sync: username/password required", null);

        var handler = new HttpClientHandler
        {
            UseCookies = true,
            CookieContainer = new System.Net.CookieContainer(),
            ServerCertificateCustomValidationCallback = (_, cert, _, errors) =>
            {
                if (cert is null) return false;
                if (string.IsNullOrEmpty(fp))
                    return errors == SslPolicyErrors.None;
                var leaf = cert as X509Certificate2 ?? new X509Certificate2(cert);
                var hash = SHA256.HashData(leaf.RawData);
                var hex = Convert.ToHexString(hash).ToLowerInvariant();
                return string.Equals(hex, fp, StringComparison.OrdinalIgnoreCase);
            },
        };
        using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(45) };
        var tid = 0;

        async Task<JsonElement?> RpcAsync(string action, string method, object? data)
        {
            tid++;
            var body = JsonSerializer.Serialize(new Dictionary<string, object?>
            {
                ["action"] = action,
                ["method"] = method,
                ["data"] = data,
                ["type"] = "rpc",
                ["tid"] = tid,
            });
            using var req = new HttpRequestMessage(HttpMethod.Post, baseUrl + "/c/router")
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json"),
            };
            using var resp = await http.SendAsync(req, ct).ConfigureAwait(false);
            var raw = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
                throw new InvalidOperationException($"HTTP {(int)resp.StatusCode}: {Trunc(raw, 200)}");
            using var doc = JsonDocument.Parse(string.IsNullOrWhiteSpace(raw) ? "{}" : raw);
            var root = doc.RootElement.Clone();
            if (TryRpcError(root, out var err))
                throw new InvalidOperationException(err);
            if (root.TryGetProperty("data", out var d) && d.ValueKind is not JsonValueKind.Null and not JsonValueKind.Undefined)
                return d.Clone();
            return null;
        }

        try
        {
            var loginData = await RpcAsync("AuthenticationManagement", "login", new object[] { user, pass, false }).ConfigureAwait(false);
            if (loginData is { } ld && ld.ValueKind == JsonValueKind.Object
                && ld.TryGetProperty("result", out var res) && res.ValueKind == JsonValueKind.String)
            {
                var r = res.GetString() ?? "";
                if (!string.Equals(r, "SUCCESS", StringComparison.OrdinalIgnoreCase)
                    && !string.Equals(r, "OK", StringComparison.OrdinalIgnoreCase)
                    && !string.IsNullOrWhiteSpace(r))
                {
                    var reason = ld.TryGetProperty("reason", out var rr) && rr.ValueKind == JsonValueKind.String ? rr.GetString() : "";
                    return (false, string.IsNullOrWhiteSpace(reason) ? $"nakivo login: {r}" : $"nakivo login: {r} ({reason})", null);
                }
            }

            var group = await RpcAsync("JobSummaryManagement", "getGroupInfo", new object[] { new object?[] { null }, 0, true }).ConfigureAwait(false);
            var ids = new List<int>();
            var seen = new HashSet<int>();
            if (group is { } g && g.TryGetProperty("children", out var children) && children.ValueKind == JsonValueKind.Array)
            {
                foreach (var ch in children.EnumerateArray())
                {
                    if (!ch.TryGetProperty("childJobIds", out var arr) || arr.ValueKind != JsonValueKind.Array)
                        continue;
                    foreach (var idEl in arr.EnumerateArray())
                    {
                        if (idEl.TryGetInt32(out var id) && seen.Add(id))
                            ids.Add(id);
                    }
                }
            }

            var jobs = new List<Dictionary<string, object?>>();
            if (ids.Count > 0)
            {
                var info = await RpcAsync("JobSummaryManagement", "getJobInfo", new object[] { ids, 0, null! }).ConfigureAwait(false);
                if (info is { } inf && inf.TryGetProperty("children", out var jobChildren) && jobChildren.ValueKind == JsonValueKind.Array)
                {
                    foreach (var j in jobChildren.EnumerateArray())
                    {
                        var idNum = j.TryGetProperty("id", out var idEl) && idEl.TryGetInt32(out var n) ? n : 0;
                        var vid = GetPropStr(j, "vid");
                        var id = !string.IsNullOrWhiteSpace(vid) ? vid! : idNum.ToString();
                        var lrState = FirstNonEmpty(GetPropStr(j, "lrState"), GetPropStr(j, "status"));
                        var lrDate = GetPropStr(j, "lrDate");
                        var lrFinish = GetPropStr(j, "lrFinishDate");
                        string? lastSuccess = null;
                        if (string.Equals(lrState, "OK", StringComparison.OrdinalIgnoreCase)
                            || string.Equals(lrState, "SUCCEEDED", StringComparison.OrdinalIgnoreCase))
                            lastSuccess = FirstNonEmpty(lrFinish, lrDate);

                        jobs.Add(new Dictionary<string, object?>
                        {
                            ["id"] = id,
                            ["name"] = GetPropStr(j, "name") ?? "",
                            ["type"] = GetPropStr(j, "jobType") ?? "",
                            ["last_status"] = lrState ?? "",
                            ["last_run_at"] = string.IsNullOrWhiteSpace(lrDate) ? null : lrDate,
                            ["last_success_at"] = string.IsNullOrWhiteSpace(lastSuccess) ? null : lastSuccess,
                        });
                    }
                }
            }

            return (true, $"nakivo_sync: {jobs.Count} job(s)", new Dictionary<string, object?>
            {
                ["jobs"] = jobs,
                ["job_count"] = jobs.Count,
                ["tenant_id"] = GetStr(payload, "tenant_id"),
            });
        }
        catch (Exception ex)
        {
            return (false, "nakivo_sync: " + Trunc(ex.Message, 400), null);
        }
    }

    private static bool TryRpcError(JsonElement root, out string msg)
    {
        foreach (var key in new[] { "message", "cause", "where" })
        {
            if (!root.TryGetProperty(key, out var el) || el.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined)
                continue;
            if (el.ValueKind == JsonValueKind.String)
            {
                var s = el.GetString();
                if (!string.IsNullOrWhiteSpace(s))
                {
                    msg = s!;
                    return true;
                }
            }
            else
            {
                msg = Trunc(el.GetRawText(), 200);
                return true;
            }
        }
        msg = "";
        return false;
    }

    private static string NormalizeFingerprint(string fp)
    {
        if (string.IsNullOrWhiteSpace(fp)) return "";
        var sb = new StringBuilder(fp.Length);
        foreach (var c in fp)
        {
            if (Uri.IsHexDigit(c))
                sb.Append(char.ToLowerInvariant(c));
        }
        return sb.ToString();
    }

    private static string GetStr(JsonElement el, string name) =>
        el.TryGetProperty(name, out var p) && p.ValueKind == JsonValueKind.String ? (p.GetString() ?? "") : "";

    private static string? GetPropStr(JsonElement el, string name) =>
        el.TryGetProperty(name, out var p) && p.ValueKind == JsonValueKind.String ? p.GetString() : null;

    private static string? FirstNonEmpty(params string?[] vals)
    {
        foreach (var v in vals)
            if (!string.IsNullOrWhiteSpace(v)) return v;
        return null;
    }

    private static string Trunc(string s, int n) => s.Length <= n ? s : s[..n];
}
