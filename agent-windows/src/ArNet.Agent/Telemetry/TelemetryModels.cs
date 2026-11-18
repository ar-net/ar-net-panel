namespace ArNet.Agent.Telemetry;

public sealed class SecurityEventDto
{
    public int EventId { get; set; }
    public DateTimeOffset TimeCreated { get; set; }
    public string Account { get; set; } = "";
    public string SourceIp { get; set; } = "";
    public int? LogonType { get; set; }
    public string Severity { get; set; } = "info";
    public Dictionary<string, object?> Raw { get; set; } = new();
}

public sealed class SystemErrorDto
{
    public string LogName { get; set; } = "";
    public string Provider { get; set; } = "";
    public int EventId { get; set; }
    public string Level { get; set; } = "Error";
    public string Message { get; set; } = "";
    public DateTimeOffset TimeCreated { get; set; }
}

public sealed class PatchDto
{
    public string Kb { get; set; } = "";
    public string Title { get; set; } = "";
    public string Classification { get; set; } = "";
    public string Severity { get; set; } = "";
    public bool Installed { get; set; }
    public bool RebootRequired { get; set; }
}

public sealed class TelemetryBatch
{
    public string BatchId { get; set; } = "";
    public List<SecurityEventDto> SecurityEvents { get; set; } = new();
    public List<SystemErrorDto> SystemErrors { get; set; } = new();
    public List<PatchDto>? Patches { get; set; }
}
