using System.Text.Json;
using System.Text.Json.Serialization;
using ArNet.Agent.Configuration;

namespace ArNet.Agent;

/// <summary>Persistent agent state (%ProgramData%\ArNet\Agent\state.json). Contains no secrets.</summary>
public sealed class AgentState
{
    public string? AgentId { get; set; }
    public string? TenantId { get; set; }
    public string? ServerUrl { get; set; }
    public string? CertThumbprint { get; set; }
    public string? CertSerial { get; set; }
    public DateTimeOffset? CertNotAfter { get; set; }
    public string? KeyName { get; set; }
    public DateTimeOffset? EnrolledAt { get; set; }
    public bool Revoked { get; set; }
    public DateTimeOffset? RevokedAt { get; set; }
    public DateTimeOffset? LastInventoryAt { get; set; }
    /// <summary>Base64 SPKI of the panel command-signing ECDSA P-256 public key.</summary>
    public string? ServerSignPubkey { get; set; }

    [JsonIgnore] public bool IsEnrolled => !string.IsNullOrEmpty(AgentId) && !string.IsNullOrEmpty(CertThumbprint);
}

public sealed class StateStore
{
    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true, PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower };
    private readonly string _path;
    private readonly object _lock = new();

    public StateStore(AgentOptions o)
    {
        Directory.CreateDirectory(o.DataDir);
        if (!OperatingSystem.IsWindows())
            try { File.SetUnixFileMode(o.DataDir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute); } catch (Exception) { }
        _path = Path.Combine(o.DataDir, "state.json");
    }

    public AgentState Load()
    {
        lock (_lock)
        {
            try { return File.Exists(_path) ? JsonSerializer.Deserialize<AgentState>(File.ReadAllText(_path), Json) ?? new() : new(); }
            catch (Exception) { return new(); }
        }
    }

    public void Save(AgentState s)
    {
        lock (_lock)
        {
            var tmp = _path + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(s, Json));
            File.Move(tmp, _path, overwrite: true);
        }
    }
}
