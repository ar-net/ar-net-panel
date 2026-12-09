using ArNet.Agent;
using ArNet.Agent.Api;
using ArNet.Agent.Configuration;
using ArNet.Agent.Security;
using ArNet.Agent.Telemetry;
using ArNet.Agent.Update;

// Ar-Net Agent — Windows Service (.NET 8). Outbound-only: the agent never opens a listening port.
// Developer mode on Linux/macOS: same code path, keys stored as 0600 PEM files instead of CNG/TPM.
if (args.Contains("--version"))
{
    Console.WriteLine($"ArNetAgent {AgentInfo.Version}");
    return 0;
}
if (args.Length >= 2 && args[0] == SelfUpdater.ApplyArg)
    return SelfUpdater.ApplyUpdate(args[1]);

var builder = Host.CreateApplicationBuilder(args);
// Load options before Windows Service registration so Scan Server binds to ArNetScanServer
// (MSI service name), not ArNetAgent — otherwise SCM start fails and the host never enrolls.
var options = AgentOptions.Load(builder.Configuration);
AgentInfo.ConfigureFromOptions(options);
builder.Services.AddWindowsService(o => o.ServiceName = AgentInfo.ServiceName);
if (OperatingSystem.IsWindows())
{
    AddEventLog(builder.Logging);
    AgentInfo.RefreshWindowsServiceDescription();
}

builder.Services.AddSingleton(options);
builder.Services.AddSingleton<StateStore>();
builder.Services.AddSingleton<IClientCertificateStore>(sp =>
    OperatingSystem.IsWindows()
        ? new WindowsCertificateStore(options, sp.GetRequiredService<ILogger<WindowsCertificateStore>>())
        : new FileCertificateStore(options));
builder.Services.AddSingleton<AgentApiClientFactory>();
builder.Services.AddSingleton<BookmarkStore>();
builder.Services.AddSingleton<TelemetryService>();
builder.Services.AddHostedService<AgentWorker>();

if (args.Contains("--check-config"))
{
    var errs = options.Validate(requireToken: false);
    foreach (var e in errs) Console.Error.WriteLine("BŁĄD: " + e);
    Console.WriteLine(errs.Count == 0 ? "Konfiguracja OK: " + options.Describe() : "Konfiguracja niepoprawna.");
    return errs.Count == 0 ? 0 : 2;
}

builder.Build().Run();
return 0;

[System.Runtime.Versioning.SupportedOSPlatform("windows")]
static void AddEventLog(ILoggingBuilder logging)
{
#pragma warning disable CA1416 // lambda runs only on Windows (guarded by caller)
    // Scan Server uses a new SCM/Event source name (ArNetScanServer). If the source is missing,
    // the first LogInformation can throw and the worker dies before enroll — host stays "Running"
    // with no panel registration. Create the source up front; fall back to ArNetAgent if needed.
    var source = AgentInfo.ServiceName;
    try
    {
        if (!System.Diagnostics.EventLog.SourceExists(source))
            System.Diagnostics.EventLog.CreateEventSource(source, "Application");
    }
    catch
    {
        source = AgentInfo.EndpointServiceName;
        try
        {
            if (!System.Diagnostics.EventLog.SourceExists(source))
                System.Diagnostics.EventLog.CreateEventSource(source, "Application");
        }
        catch
        {
            // Last resort: skip Event Log (console / debug providers still work when interactive).
            return;
        }
    }
    logging.AddEventLog(s => { s.SourceName = source; s.LogName = "Application"; });
#pragma warning restore CA1416
}
