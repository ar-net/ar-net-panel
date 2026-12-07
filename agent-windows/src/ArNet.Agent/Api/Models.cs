using System.Text.Json;
using System.Text.Json.Serialization;

namespace ArNet.Agent.Api;

public sealed class EnrollRequest
{
    [JsonPropertyName("enrollment_token")]
    public string? EnrollmentToken { get; set; }

    [JsonPropertyName("license_key")]
    public string? LicenseKey { get; set; }

    [JsonPropertyName("csr_pem")]
    public string CsrPem { get; set; } = "";

    [JsonPropertyName("hostname")]
    public string Hostname { get; set; } = "";

    [JsonPropertyName("machine_guid")]
    public string MachineGuid { get; set; } = "";

    [JsonPropertyName("os_version")]
    public string OsVersion { get; set; } = "";

    [JsonPropertyName("agent_version")]
    public string AgentVersion { get; set; } = "";

    public EnrollRequest() { }

    public EnrollRequest(string? enrollmentToken, string? licenseKey, string csrPem, string hostname, string machineGuid, string osVersion, string agentVersion)
    {
        EnrollmentToken = enrollmentToken;
        LicenseKey = licenseKey;
        CsrPem = csrPem;
        Hostname = hostname;
        MachineGuid = machineGuid;
        OsVersion = osVersion;
        AgentVersion = agentVersion;
    }
}

public sealed record EnrollResponse(string AgentId, string TenantId, string CertPem, string CaChainPem, string CertSerial, DateTimeOffset CertNotAfter, int HeartbeatIntervalSec, string? ServerVersion, string? ServerSignPubkey);

public sealed record HeartbeatRequest(
    string AgentVersion,
    long UptimeSec,
    Dictionary<string, string> ModulesStatus,
    string Hostname,
    string OsVersion,
    double? CpuPct = null,
    double? MemPct = null,
    double? DiskPct = null,
    double? NetBps = null,
    string? ActiveUrl = null,
    string? ActiveTitle = null,
    bool? BehindNat = null);

public sealed record HeartbeatResponse(string Status, string AgentId, DateTimeOffset ServerTime, int HeartbeatIntervalSec, int CommandsPending,
    bool RenewRecommended, DateTimeOffset CertNotAfter, bool UpdateAvailable, string? MinAgentVersion, string? ServerSignPubkey,
    JsonElement? UsbPolicy = null, JsonElement? ActivityPolicy = null, bool RelayRecommended = false, string? RelayWsPath = null);

public sealed record InventoryRequest(DateTimeOffset CollectedAt, Dictionary<string, object?> Data);

public sealed record AgentCommand(string Id, string Type, JsonElement Payload, string Nonce, DateTimeOffset NotBefore, DateTimeOffset ExpiresAt, string? Signature);

public sealed record CommandsResponse(List<AgentCommand> Commands, int PollIntervalSec, string? ServerSignPubkey = null);

public sealed record CommandResult(string Status, int ExitCode, string LogTail, Dictionary<string, object?>? Details);

public sealed record RenewRequest(string CsrPem);

public sealed record RenewResponse(string CertPem, string CaChainPem, string CertSerial, DateTimeOffset CertNotAfter);

public sealed record TelemetryResponse(bool Ok, bool Duplicate, Dictionary<string, int>? Accepted);

public sealed record ApiErrorBody(ApiErrorDetail? Error);
public sealed record ApiErrorDetail(string Code, string Message);

public sealed class WebFilterDynamicSnapshot
{
    public string Revision { get; set; } = "";
    public int Count { get; set; }
    public List<WebFilterDynamicPattern> Patterns { get; set; } = new();
}

public sealed class WebFilterDynamicPattern
{
    public string Kind { get; set; } = "website";
    public string Pattern { get; set; } = "";
    public string Action { get; set; } = "block";
}

public static class ApiJson
{
    public static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        DefaultIgnoreCondition = JsonIgnoreCondition.Never,
        PropertyNameCaseInsensitive = false,
    };
}

/// <summary>Error returned by the panel ({"error":{"code","message"}}).</summary>
public sealed class AgentApiException : Exception
{
    public int Status { get; }
    public string Code { get; }
    public AgentApiException(int status, string code, string message) : base($"HTTP {status} {code}: {message}") { Status = status; Code = code; }
    public bool IsRevoked => Status == 403 && Code == "agent_revoked";
    public bool NeedsReEnroll => Status == 401 && Code is "unknown_certificate" or "certificate_expired" or "client_cert_required";
}
