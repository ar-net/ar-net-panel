using ArNet.Agent.Api;
using ArNet.Agent.Configuration;

namespace ArNet.Agent.Telemetry;

/// <summary>Collects Event Log + WUA snapshot and posts idempotent batches to /agent/v1/telemetry.</summary>
public sealed class TelemetryService
{
    private readonly AgentOptions _o;
    private readonly BookmarkStore _bookmarks;
    private readonly ILogger<TelemetryService> _log;
    private DateTimeOffset _nextRun = DateTimeOffset.MinValue;

    public TelemetryService(AgentOptions o, BookmarkStore bookmarks, ILogger<TelemetryService> log)
    {
        _o = o; _bookmarks = bookmarks; _log = log;
    }

    public bool Due => DateTimeOffset.UtcNow >= _nextRun;

    public void ScheduleSoon() => _nextRun = DateTimeOffset.UtcNow.AddSeconds(15);

    public async Task RunOnceAsync(AgentApiClient client, CancellationToken ct)
    {
        var cursors = _bookmarks.Load();
        var batch = new TelemetryBatch { BatchId = NewBatchId() };

        if (!string.IsNullOrEmpty(_o.SimulatedEventsFile) && File.Exists(_o.SimulatedEventsFile))
        {
            var (sec, err) = SecurityLogCollector.FromSimulatedFile(_o.SimulatedEventsFile);
            batch.SecurityEvents = sec;
            batch.SystemErrors = err;
            cursors.Initialized = true;
        }
        else if (OperatingSystem.IsWindows())
        {
            var (sec, err, next) = SecurityLogCollector.Collect(cursors, _log);
            batch.SecurityEvents = sec;
            batch.SystemErrors = err;
            cursors = next;
        }

        var patchDue = cursors.LastPatchScanAt is null || DateTimeOffset.UtcNow - cursors.LastPatchScanAt > _o.PatchScanInterval;
        if (patchDue && !_o.WuMock)
        {
            var patches = PatchCollector.Collect(_log);
            batch.Patches = patches;
            cursors.LastPatchScanAt = DateTimeOffset.UtcNow;
            _log.LogInformation("Skan WUA: {N} oczekujących KB.", patches.Count);
        }
        else if (_o.WuMock)
        {
            batch.Patches = new List<PatchDto>();
            cursors.LastPatchScanAt = DateTimeOffset.UtcNow;
        }

        if (batch.SecurityEvents.Count == 0 && batch.SystemErrors.Count == 0 && batch.Patches is null)
        {
            _bookmarks.Save(cursors);
            _nextRun = DateTimeOffset.UtcNow + _o.TelemetryInterval;
            return;
        }

        await client.TelemetryAsync(batch, ct).ConfigureAwait(false);
        _bookmarks.Save(cursors);
        _log.LogInformation("Wysłano telemetrię {Batch}: security={S}, errors={E}, patches={P}.",
            batch.BatchId, batch.SecurityEvents.Count, batch.SystemErrors.Count, batch.Patches?.Count);
        _nextRun = DateTimeOffset.UtcNow + _o.TelemetryInterval;
    }

    private static string NewBatchId()
    {
        var id = "tel-" + DateTimeOffset.UtcNow.ToUnixTimeSeconds() + "-" + Guid.NewGuid().ToString("N")[..12];
        return id.Length <= 80 ? id : id[..80];
    }
}
