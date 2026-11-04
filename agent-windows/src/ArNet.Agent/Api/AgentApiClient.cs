using System.Net;
using System.Net.Http.Json;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using ArNet.Agent.Configuration;
using ArNet.Agent.Security;

namespace ArNet.Agent.Api;

/// <summary>HTTPS client for /agent/v1. Outbound only, TLS 1.2/1.3, server certificate validated (CA file + pin).</summary>
public sealed class AgentApiClient : IDisposable
{
    private readonly HttpClient _http;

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
        _http = new HttpClient(handler) { BaseAddress = new Uri(server.GetLeftPart(UriPartial.Authority) + "/"), Timeout = TimeSpan.FromSeconds(60) };
        _http.DefaultRequestHeaders.UserAgent.ParseAdd($"ArNetAgent/{AgentInfo.Version}");
    }

    public Task<EnrollResponse> EnrollAsync(EnrollRequest r, CancellationToken ct) => PostAsync<EnrollResponse>("agent/v1/enroll", r, ct);
    public Task<HeartbeatResponse> HeartbeatAsync(HeartbeatRequest r, CancellationToken ct) => PostAsync<HeartbeatResponse>("agent/v1/heartbeat", r, ct);
    public Task InventoryAsync(InventoryRequest r, CancellationToken ct) => PostAsync<Dictionary<string, object>>("agent/v1/inventory", r, ct);
    public Task<RenewResponse> RenewAsync(RenewRequest r, CancellationToken ct) => PostAsync<RenewResponse>("agent/v1/renew", r, ct);
    public Task AckAsync(string id, CancellationToken ct) => PostAsync<Dictionary<string, object>>($"agent/v1/commands/{Uri.EscapeDataString(id)}/ack", new { }, ct);
    public Task ResultAsync(string id, CommandResult r, CancellationToken ct) => PostAsync<Dictionary<string, object>>($"agent/v1/commands/{Uri.EscapeDataString(id)}/result", r, ct);

    public async Task<CommandsResponse> CommandsAsync(CancellationToken ct)
    {
        using var resp = await _http.GetAsync("agent/v1/commands", ct).ConfigureAwait(false);
        await EnsureOk(resp, ct).ConfigureAwait(false);
        return (await resp.Content.ReadFromJsonAsync<CommandsResponse>(ApiJson.Options, ct).ConfigureAwait(false))!;
    }

    /// <summary>OTA skeleton: true when the server offers an update (F2 server: always 204 = false).</summary>
    public async Task<bool> UpdateCheckAsync(CancellationToken ct)
    {
        using var resp = await _http.GetAsync($"agent/v1/update-check?version={Uri.EscapeDataString(AgentInfo.Version)}", ct).ConfigureAwait(false);
        if (resp.StatusCode == HttpStatusCode.NoContent) return false;
        await EnsureOk(resp, ct).ConfigureAwait(false);
        return true; // TODO(F5): parse + verify Ed25519 manifest, hand over to ArNet.Updater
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
