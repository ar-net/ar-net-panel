using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using ArNet.Agent.Configuration;
using ArNet.Agent.Security;
using ArNet.Agent.Telemetry;

namespace ArNet.Agent.Api;

/// <summary>HTTPS client for /agent/v1. Outbound only, TLS 1.2/1.3, server certificate validated (CA file + pin).</summary>
public sealed class AgentApiClient : IDisposable
{
    private readonly HttpClient _http;
    private readonly SocketsHttpHandler? _handler;

    internal AgentApiClient(HttpClient http) => _http = http;

    internal AgentApiClient(Uri server, ServerCertificateValidator validator, X509Certificate2? clientCert)
    {
        var handler = new SocketsHttpHandler
        {
            PooledConnectionLifetime = TimeSpan.FromMinutes(10),
            ConnectTimeout = TimeSpan.FromSeconds(15),
            AutomaticDecompression = DecompressionMethods.None,
            AllowAutoRedirect = false,
            UseProxy = true,
            SslOptions =
            {
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                RemoteCertificateValidationCallback = validator.Validate,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            },
        };
        if (clientCert != null)
        {
            handler.SslOptions.ClientCertificates = new X509CertificateCollection { clientCert };
            handler.SslOptions.LocalCertificateSelectionCallback = (_, _, _, _, _) => clientCert;
        }
        _handler = handler;
        _http = new HttpClient(handler) { BaseAddress = new Uri(server.GetLeftPart(UriPartial.Authority) + "/"), Timeout = TimeSpan.FromSeconds(60) };
        _http.DefaultRequestHeaders.UserAgent.ParseAdd($"ArNetAgent/{AgentInfo.Version}");
    }

    public Task<EnrollResponse> EnrollAsync(EnrollRequest r, CancellationToken ct) => PostAsync<EnrollResponse>("agent/v1/enroll", r, ct);
    public Task<HeartbeatResponse> HeartbeatAsync(HeartbeatRequest r, CancellationToken ct) => PostAsync<HeartbeatResponse>("agent/v1/heartbeat", r, ct);
    public Task InventoryAsync(InventoryRequest r, CancellationToken ct) => PostAsync<Dictionary<string, object>>("agent/v1/inventory", r, ct);
    public Task ActivityAsync(Activity.ActivityBatch batch, CancellationToken ct) =>
        PostAsync<Dictionary<string, object>>("agent/v1/activity", new
        {
            collected_at = batch.CollectedAt,
            account = batch.Account,
            active_url = batch.ActiveUrl,
            active_title = batch.ActiveTitle,
            sessions = batch.Sessions.Select(s => new
            {
                started_at = s.StartedAt,
                ended_at = s.EndedAt,
                active_seconds = s.ActiveSeconds,
                idle_seconds = s.IdleSeconds,
            }),
            apps = batch.Apps.Select(a => new
            {
                day = a.Day,
                exe_name = a.ExeName,
                display_name = a.DisplayName,
                active_ms = a.ActiveMs,
                running_ms = a.RunningMs,
                elevated = a.Elevated,
            }),
            websites = batch.Websites.Select(w => new
            {
                day = w.Day,
                account = w.Account,
                host = w.Host,
                visits = w.Visits,
                active_seconds = w.ActiveSeconds,
                last_seen_at = w.LastSeenAt,
                last_title = w.LastTitle,
                last_url = w.LastUrl,
                active_title = w.ActiveTitle,
                active_url = w.ActiveUrl,
            }),
            website_pages = batch.WebsitePages.Select(p => new
            {
                day = p.Day,
                account = p.Account,
                host = p.Host,
                url = p.Url,
                title = p.Title,
                visits = p.Visits,
                active_seconds = p.ActiveSeconds,
                last_seen_at = p.LastSeenAt,
                active_title = p.ActiveTitle,
                active_url = p.ActiveUrl,
            }),
            prints = batch.Prints.Select(p => new
            {
                observed_at = p.ObservedAt,
                printer = p.Printer,
                document_name = p.DocumentName,
                pages = p.Pages,
                job_status = p.JobStatus,
            }),
            bandwidth = batch.Bandwidth is null ? null : new
            {
                day = batch.Bandwidth.Day,
                bytes_in_local = batch.Bandwidth.BytesInLocal,
                bytes_out_local = batch.Bandwidth.BytesOutLocal,
                bytes_in_internet = batch.Bandwidth.BytesInInternet,
                bytes_out_internet = batch.Bandwidth.BytesOutInternet,
            },
            screenshots = batch.Screenshots.Select(s => new
            {
                taken_at = s.TakenAt,
                account = s.Account,
                width = s.Width,
                height = s.Height,
                content_type = s.ContentType,
                data_base64 = s.DataBase64,
            }),
            emails = batch.Emails.Select(e => new
            {
                observed_at = e.ObservedAt,
                account = e.Account,
                direction = e.Direction,
                mail_from = e.MailFrom,
                mail_to = e.MailTo,
                subject = e.Subject,
                message_id = e.MessageId,
            }),
            usb_files = batch.UsbFiles.Select(u => new
            {
                observed_at = u.ObservedAt,
                device_id = u.DeviceId,
                path = u.Path,
                operation = u.Operation,
                bytes = u.Bytes,
                account = u.Account,
            }),
            block_violations = batch.BlockViolations.Select(v => new
            {
                observed_at = v.ObservedAt,
                kind = v.Kind,
                target = v.Target,
                detail = v.Detail,
                url = v.Url,
                account = v.Account,
                count = v.Count,
            }),
        }, ct);
    public Task<RenewResponse> RenewAsync(RenewRequest r, CancellationToken ct) => PostAsync<RenewResponse>("agent/v1/renew", r, ct);
    public Task AckAsync(string id, CancellationToken ct) => PostAsync<Dictionary<string, object>>($"agent/v1/commands/{Uri.EscapeDataString(id)}/ack", new { }, ct);
    public Task HelpdeskBroadcastAckAsync(string broadcastId, string? windowsAccount, CancellationToken ct) =>
        PostAsync<Dictionary<string, object>>(
            $"agent/v1/helpdesk/broadcasts/{Uri.EscapeDataString(broadcastId)}/ack",
            new { windows_account = windowsAccount ?? "" }, ct);
    public Task ResultAsync(string id, CommandResult r, CancellationToken ct) => PostAsync<Dictionary<string, object>>($"agent/v1/commands/{Uri.EscapeDataString(id)}/result", r, ct);
    public Task<TelemetryResponse> TelemetryAsync(TelemetryBatch batch, CancellationToken ct) =>
        PostAsync<TelemetryResponse>("agent/v1/telemetry", new
        {
            batch_id = batch.BatchId,
            security_events = batch.SecurityEvents.Select(e => new
            {
                event_id = e.EventId,
                time_created = e.TimeCreated.UtcDateTime,
                account = e.Account,
                source_ip = e.SourceIp,
                logon_type = e.LogonType,
                severity = e.Severity,
                raw = e.Raw,
            }),
            system_errors = batch.SystemErrors.Select(e => new
            {
                log_name = e.LogName,
                provider = e.Provider,
                event_id = e.EventId,
                level = e.Level,
                message = e.Message,
                time_created = e.TimeCreated.UtcDateTime,
            }),
            patches = batch.Patches?.Select(p => new
            {
                kb = p.Kb,
                title = p.Title,
                classification = p.Classification,
                severity = p.Severity,
                installed = p.Installed,
                reboot_required = p.RebootRequired,
            }),
        }, ct);

    public async Task<CommandsResponse> CommandsAsync(CancellationToken ct)
    {
        using var resp = await _http.GetAsync("agent/v1/commands", ct).ConfigureAwait(false);
        await EnsureOk(resp, ct).ConfigureAwait(false);
        return (await resp.Content.ReadFromJsonAsync<CommandsResponse>(ApiJson.Options, ct).ConfigureAwait(false))!;
    }

    /// <summary>
    /// Dynamic WWW filter snapshot (CERT-scale). Pass local revision as If-None-Match for 304.
    /// Returns null when not modified.
    /// </summary>
    public async Task<WebFilterDynamicSnapshot?> GetWebFilterDynamicAsync(string? ifNoneMatch, CancellationToken ct)
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, "agent/v1/webfilter/dynamic");
        if (!string.IsNullOrWhiteSpace(ifNoneMatch))
            req.Headers.TryAddWithoutValidation("If-None-Match", ifNoneMatch.Trim());
        using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
        if (resp.StatusCode == HttpStatusCode.NotModified) return null;
        await EnsureOk(resp, ct).ConfigureAwait(false);
        return await resp.Content.ReadFromJsonAsync<WebFilterDynamicSnapshot>(ApiJson.Options, ct).ConfigureAwait(false);
    }

    /// <summary>Returns true when the server advertises a newer package than <see cref="AgentInfo.Version"/>.</summary>
    public async Task<bool> UpdateCheckAsync(CancellationToken ct)
    {
        using var resp = await _http.GetAsync($"agent/v1/update-check?version={Uri.EscapeDataString(AgentInfo.Version)}", ct).ConfigureAwait(false);
        if (resp.StatusCode == HttpStatusCode.NoContent) return false;
        await EnsureOk(resp, ct).ConfigureAwait(false);
        return true;
    }

    /// <summary>
    /// Streams a package (or any mTLS GET) to a local file with Range resume, retries, and
    /// idle-stall detection. Shared <see cref="HttpClient.Timeout"/> (60s) does not apply —
    /// large OTA ZIPs over WAN must not abort mid-transfer.
    /// </summary>
    public async Task DownloadToFileAsync(string relativePath, string destPath, CancellationToken ct)
    {
        const int maxAttempts = 12;
        var idleStall = TimeSpan.FromMinutes(3);
        var attemptCeiling = TimeSpan.FromMinutes(45);
        var tmp = destPath + ".partial";
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(destPath))!);

        HttpClient? owned = null;
        var http = _http;
        if (_handler != null)
        {
            owned = new HttpClient(_handler, disposeHandler: false)
            {
                BaseAddress = _http.BaseAddress,
                Timeout = Timeout.InfiniteTimeSpan,
            };
            owned.DefaultRequestHeaders.UserAgent.ParseAdd($"ArNetAgent/{AgentInfo.Version}");
            http = owned;
        }

        using (owned)
        {
            Exception? last = null;
            for (var attempt = 1; attempt <= maxAttempts; attempt++)
            {
                ct.ThrowIfCancellationRequested();
                long offset = 0;
                try
                {
                    if (File.Exists(tmp))
                        offset = new FileInfo(tmp).Length;
                    else if (File.Exists(destPath))
                    {
                        // Prefer a clean partial; do not append onto a finished dest.
                        try { File.Delete(destPath); } catch (IOException) { /* retry path below */ }
                    }

                    using var req = new HttpRequestMessage(HttpMethod.Get, relativePath);
                    if (offset > 0)
                        req.Headers.Range = new RangeHeaderValue(offset, null);

                    using var attemptCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    attemptCts.CancelAfter(attemptCeiling);

                    using var resp = await http
                        .SendAsync(req, HttpCompletionOption.ResponseHeadersRead, attemptCts.Token)
                        .ConfigureAwait(false);

                    // Server ignored Range → restart from byte 0.
                    if (offset > 0 && resp.StatusCode == HttpStatusCode.OK)
                    {
                        offset = 0;
                        try { File.Delete(tmp); } catch (IOException) { /* recreate below */ }
                    }
                    else if (offset > 0 && resp.StatusCode != HttpStatusCode.PartialContent)
                    {
                        await EnsureOk(resp, attemptCts.Token).ConfigureAwait(false);
                        throw new AgentApiException((int)resp.StatusCode, "download_range_unsupported",
                            $"serwer nie obsłużył Range (HTTP {(int)resp.StatusCode})");
                    }
                    else if (offset == 0)
                    {
                        await EnsureOk(resp, attemptCts.Token).ConfigureAwait(false);
                    }

                    var expectedTotal = ResolveExpectedTotal(resp, offset);

                    var mode = offset > 0 && resp.StatusCode == HttpStatusCode.PartialContent
                        ? FileMode.Append
                        : FileMode.Create;
                    await using (var fs = new FileStream(tmp, mode, FileAccess.Write, FileShare.None, 64 * 1024,
                                     FileOptions.Asynchronous | FileOptions.SequentialScan))
                    {
                        await CopyWithIdleTimeoutAsync(resp.Content, fs, idleStall, attemptCts.Token)
                            .ConfigureAwait(false);
                    }

                    var got = new FileInfo(tmp).Length;
                    if (expectedTotal is long exp && got < exp)
                    {
                        last = new IOException($"pobrano {got}/{exp} B — wznawiam (próba {attempt}/{maxAttempts})");
                        await Task.Delay(Backoff(attempt), ct).ConfigureAwait(false);
                        continue;
                    }

                    File.Move(tmp, destPath, overwrite: true);
                    return;
                }
                catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
                {
                    last = ex;
                    if (ct.IsCancellationRequested) throw;
                    if (attempt >= maxAttempts) break;
                    await Task.Delay(Backoff(attempt), ct).ConfigureAwait(false);
                }
            }

            throw last ?? new IOException($"nie udało się pobrać {relativePath} po {maxAttempts} próbach");
        }
    }

    private static long? ResolveExpectedTotal(HttpResponseMessage resp, long requestOffset)
    {
        if (resp.Content.Headers.ContentRange?.Length is long total && total > 0)
            return total;
        if (resp.Content.Headers.ContentLength is long len && len >= 0)
        {
            if (resp.StatusCode == HttpStatusCode.PartialContent)
                return requestOffset + len;
            return len;
        }
        return null;
    }

    private static TimeSpan Backoff(int attempt) =>
        TimeSpan.FromSeconds(Math.Min(60, Math.Pow(2, Math.Min(attempt, 5))));

    private static async Task CopyWithIdleTimeoutAsync(HttpContent content, Stream dest, TimeSpan idle, CancellationToken ct)
    {
        await using var src = await content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        var buffer = new byte[64 * 1024];
        while (true)
        {
            using var idleCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            idleCts.CancelAfter(idle);
            int read;
            try
            {
                read = await src.ReadAsync(buffer.AsMemory(0, buffer.Length), idleCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                throw new IOException($"pobieranie zatrzymało się na {idle.TotalSeconds:0}s bez danych — wznawiam");
            }
            if (read == 0) break;
            await dest.WriteAsync(buffer.AsMemory(0, read), ct).ConfigureAwait(false);
        }
        await dest.FlushAsync(ct).ConfigureAwait(false);
    }

    /// <summary>Uploads a local file stream via mTLS POST (remote file transfer).</summary>
    public async Task UploadFileAsync(string relativePath, Stream content, string contentType, CancellationToken ct)
    {
        using var req = new HttpRequestMessage(HttpMethod.Post, relativePath);
        req.Content = new StreamContent(content);
        req.Content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue(
            string.IsNullOrWhiteSpace(contentType) ? "application/octet-stream" : contentType);
        await SendOkAsync(req, ct).ConfigureAwait(false);
    }

    public async Task RemoteHelloAsync(string sessionId, string token, int width, int height, string note, CancellationToken ct,
        string? desktop = null, bool secureDesktop = false, string? phase = null)
    {
        using var req = new HttpRequestMessage(HttpMethod.Post, $"agent/v1/remote/{Uri.EscapeDataString(sessionId)}/hello");
        req.Headers.TryAddWithoutValidation("X-Arnet-Remote-Token", token);
        req.Content = JsonContent.Create(new
        {
            width,
            height,
            note,
            desktop = desktop ?? "",
            secure_desktop = secureDesktop,
            phase = phase ?? "",
        }, options: ApiJson.Options);
        await SendOkAsync(req, ct).ConfigureAwait(false);
    }

    public async Task RemoteFrameAsync(string sessionId, string token, byte[] jpeg, int width, int height, CancellationToken ct,
        string? desktop = null, bool secureDesktop = false, string? phase = null,
        int? rectX = null, int? rectY = null, int? rectW = null, int? rectH = null)
    {
        using var req = new HttpRequestMessage(HttpMethod.Post, $"agent/v1/remote/{Uri.EscapeDataString(sessionId)}/frame");
        req.Headers.TryAddWithoutValidation("X-Arnet-Remote-Token", token);
        req.Headers.TryAddWithoutValidation("X-Frame-Width", width.ToString());
        req.Headers.TryAddWithoutValidation("X-Frame-Height", height.ToString());
        if (!string.IsNullOrEmpty(desktop))
            req.Headers.TryAddWithoutValidation("X-Helper-Desktop", desktop);
        if (!string.IsNullOrEmpty(phase))
            req.Headers.TryAddWithoutValidation("X-Stream-Phase", phase);
        if (secureDesktop)
            req.Headers.TryAddWithoutValidation("X-Secure-Desktop", "1");
        if (rectX is int x && rectY is int y && rectW is int rw && rectH is int rh)
            req.Headers.TryAddWithoutValidation("X-Frame-Rect", $"{x},{y},{rw},{rh}");
        req.Content = new ByteArrayContent(jpeg);
        req.Content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("image/jpeg");
        await SendOkAsync(req, ct).ConfigureAwait(false);
    }

    /// <summary>Opens the persistent remote session tunnel over the same mTLS connection settings.</summary>
    public Task<System.Net.WebSockets.ClientWebSocket> ConnectRemoteWsAsync(string sessionId, string token, CancellationToken ct)
        => ConnectRemoteWsAsync(sessionId, token, useRelay: false, ct);

    /// <summary>Opens the agent remote or Cloud Relay dial-out tunnel (mTLS → wss).</summary>
    public async Task<System.Net.WebSockets.ClientWebSocket> ConnectRemoteWsAsync(string sessionId, string token, bool useRelay, CancellationToken ct)
    {
        if (_handler == null) throw new InvalidOperationException("remote tunnel requires the mTLS handler");
        var path = useRelay
            ? $"agent/v1/relay/session/{Uri.EscapeDataString(sessionId)}"
            : $"agent/v1/remote/{Uri.EscapeDataString(sessionId)}/ws";
        return await ConnectAgentWsAsync(path, token, ct).ConfigureAwait(false);
    }

    /// <summary>Persistent Cloud Relay dial-out socket (optional; panel may push attach messages).</summary>
    public Task<System.Net.WebSockets.ClientWebSocket> ConnectRelayPersistentAsync(CancellationToken ct)
        => ConnectAgentWsAsync("agent/v1/relay", remoteToken: null, ct);

    private async Task<System.Net.WebSockets.ClientWebSocket> ConnectAgentWsAsync(string relativePath, string? remoteToken, CancellationToken ct)
    {
        if (_handler == null) throw new InvalidOperationException("websocket requires the mTLS handler");
        var uri = new UriBuilder(new Uri(_http.BaseAddress!, relativePath)) { Scheme = "wss" }.Uri;
        var ws = new System.Net.WebSockets.ClientWebSocket();
        if (!string.IsNullOrEmpty(remoteToken))
            ws.Options.SetRequestHeader("X-Arnet-Remote-Token", remoteToken);
        ws.Options.SetRequestHeader("User-Agent", $"ArNetAgent/{AgentInfo.Version}");
        ws.Options.KeepAliveInterval = TimeSpan.FromSeconds(15);
        try
        {
            await ws.ConnectAsync(uri, new HttpMessageInvoker(_handler, disposeHandler: false), ct).ConfigureAwait(false);
        }
        catch
        {
            ws.Dispose();
            throw;
        }
        return ws;
    }

    public async Task<Remote.RemoteEventsResponse> RemoteEventsAsync(string sessionId, string token, long after, CancellationToken ct, int waitMs = 0)
    {
        var wait = waitMs > 0 ? $"&wait_ms={waitMs}" : "";
        using var req = new HttpRequestMessage(HttpMethod.Get, $"agent/v1/remote/{Uri.EscapeDataString(sessionId)}/events?after={after}{wait}");
        req.Headers.TryAddWithoutValidation("X-Arnet-Remote-Token", token);
        using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
        await EnsureOk(resp, ct).ConfigureAwait(false);
        return (await resp.Content.ReadFromJsonAsync<Remote.RemoteEventsResponse>(ApiJson.Options, ct).ConfigureAwait(false))!;
    }

    public async Task RemoteByeAsync(string sessionId, string token, string error, CancellationToken ct)
    {
        using var req = new HttpRequestMessage(HttpMethod.Post, $"agent/v1/remote/{Uri.EscapeDataString(sessionId)}/bye");
        req.Headers.TryAddWithoutValidation("X-Arnet-Remote-Token", token);
        req.Content = JsonContent.Create(new { error }, options: ApiJson.Options);
        await SendOkAsync(req, ct).ConfigureAwait(false);
    }

    private async Task SendOkAsync(HttpRequestMessage req, CancellationToken ct)
    {
        using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
        await EnsureOk(resp, ct).ConfigureAwait(false);
    }

    private async Task<T> PostAsync<T>(string path, object body, CancellationToken ct)
    {
        using var resp = await _http.PostAsJsonAsync(path, body, ApiJson.Options, ct).ConfigureAwait(false);
        await EnsureOk(resp, ct).ConfigureAwait(false);
        return (await resp.Content.ReadFromJsonAsync<T>(ApiJson.Options, ct).ConfigureAwait(false))!;
    }

    private static async Task EnsureOk(HttpResponseMessage resp, CancellationToken ct)
    {
        if (resp.IsSuccessStatusCode) return;
        string code = "http_error", msg = resp.ReasonPhrase ?? "";
        try
        {
            var e = await resp.Content.ReadFromJsonAsync<ApiErrorBody>(ApiJson.Options, ct).ConfigureAwait(false);
            if (e?.Error != null) { code = e.Error.Code; msg = e.Error.Message; }
        }
        catch (Exception) { }
        throw new AgentApiException((int)resp.StatusCode, code, msg);
    }

    public void Dispose() => _http.Dispose();
}

/// <summary>Creates API clients (anonymous for enrollment, mTLS for everything else).</summary>
public sealed class AgentApiClientFactory
{
    private readonly AgentOptions _o;
    private readonly Lazy<ServerCertificateValidator> _validator;

    public AgentApiClientFactory(AgentOptions o)
    {
        _o = o;
        _validator = new(() => new ServerCertificateValidator(o.ServerCaFile, o.ServerPins));
    }

    public AgentApiClient Anonymous() => new(_o.ServerUrl!, _validator.Value, null);
    public AgentApiClient WithCertificate(X509Certificate2 cert) => new(_o.ServerUrl!, _validator.Value, cert);
}
