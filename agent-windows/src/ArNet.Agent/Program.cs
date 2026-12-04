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
builder.Services.AddWindowsService(o => o.ServiceName = AgentInfo.ServiceName);
if (OperatingSystem.IsWindows())
{
    AddEventLog(builder.Logging);
    AgentInfo.RefreshWindowsServiceDescription();
}

var options = AgentOptions.Load(builder.Configuration);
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
    logging.AddEventLog(s => { s.SourceName = AgentInfo.ServiceName; s.LogName = "Application"; });
#pragma warning restore CA1416
}
