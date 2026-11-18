using System.Text.Json;
using ArNet.Agent.Configuration;

namespace ArNet.Agent.Telemetry;

/// <summary>Persists Event Log bookmarks + last patch scan time under the agent data directory.</summary>
public sealed class BookmarkStore
{
    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true, PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower };
    private readonly string _path;
    private readonly object _lock = new();

    public BookmarkStore(AgentOptions o)
    {
        Directory.CreateDirectory(o.DataDir);
        _path = Path.Combine(o.DataDir, "telemetry-cursors.json");
    }

    public TelemetryCursors Load()
    {
        lock (_lock)
        {
            try { return File.Exists(_path) ? JsonSerializer.Deserialize<TelemetryCursors>(File.ReadAllText(_path), Json) ?? new() : new(); }
            catch (Exception) { return new(); }
        }
    }

    public void Save(TelemetryCursors c)
    {
        lock (_lock)
        {
            var tmp = _path + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(c, Json));
            File.Move(tmp, _path, overwrite: true);
        }
    }
}

public sealed class TelemetryCursors
{
    public DateTimeOffset? LastPatchScanAt { get; set; }
    /// <summary>UTC water-mark for the next Event Log catch-up window.</summary>
    public DateTimeOffset? CatchUpFromUtc { get; set; }
    public long SecurityMaxRecordId { get; set; }
    public long SystemMaxRecordId { get; set; }
    public long ApplicationMaxRecordId { get; set; }
    public bool Initialized { get; set; }
}
