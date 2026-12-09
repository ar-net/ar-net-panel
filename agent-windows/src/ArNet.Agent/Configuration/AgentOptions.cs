using Microsoft.Win32;

namespace ArNet.Agent.Configuration;

/// <summary>
/// Agent configuration. Sources (highest priority first):
///   1. environment variables ARNET_AGENT_SERVER_URL, ARNET_AGENT_ENROLL_TOKEN, ARNET_AGENT_SERVER_CA_FILE,
///      ARNET_AGENT_SERVER_PIN, ARNET_AGENT_DATA_DIR, ARNET_AGENT_USE_TPM (developer mode / tests),
///   2. registry HKLM\SOFTWARE\ArNet\Agent (written by the MSI: SERVER_URL, ENROLL_TOKEN, SERVER_CA_FILE, SERVER_PIN),
///   3. %ProgramData%\ArNet\Agent\agent.json (written by Install-ArNetAgent.ps1).
/// The enrollment token is deleted from the registry / agent.json right after a successful enrollment.
/// </summary>
public sealed class AgentOptions
{
    public const string RegistryPath = @"SOFTWARE\ArNet\Agent";
    public const string ScanServerRegistryPath = @"SOFTWARE\ArNet\ScanServer";
    public const string RoleEndpoint = "endpoint";
    public const string RoleScanServer = "scan_server";

    public Uri? ServerUrl { get; set; }
    public string? EnrollToken { get; set; }
    /// <summary>Multi-seat product license key (AR-…) binding the host to a tenant. Preferred over one-time EnrollToken.</summary>
    public string? LicenseKey { get; set; }
    public string? ServerCaFile { get; set; }
    public IReadOnlyList<string> ServerPins { get; set; } = Array.Empty<string>();
    public string DataDir { get; set; } = DefaultDataDir();
    /// <summary>endpoint (default workstation agent) or scan_server (LAN probe on Windows Server).</summary>
    public string AgentRole { get; set; } = RoleEndpoint;
    public bool IsScanServer => string.Equals(AgentRole, RoleScanServer, StringComparison.OrdinalIgnoreCase);
    public bool UseTpm { get; set; } = true;
    public TimeSpan HeartbeatInterval { get; set; } = TimeSpan.FromSeconds(60);
    public TimeSpan InventoryInterval { get; set; } = TimeSpan.FromHours(6);
    public TimeSpan TelemetryInterval { get; set; } = TimeSpan.FromMinutes(5);
    public TimeSpan PatchScanInterval { get; set; } = TimeSpan.FromHours(6);
    /// <summary>Dev: JSON file with security_events instead of Event Log.</summary>
    public string? SimulatedEventsFile { get; set; }
    /// <summary>Dev: skip WUA COM and send empty patch snapshot.</summary>
    public bool WuMock { get; set; }

    public string ConfigFile => Path.Combine(DataDir, "agent.json");

    public static string DefaultDataDir() =>
        OperatingSystem.IsWindows()
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ArNet", "Agent")
            : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".arnet-agent");

    public static string DefaultScanServerDataDir() =>
        OperatingSystem.IsWindows()
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ArNet", "ScanServer")
            : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".arnet-scan-server");

    public static AgentOptions Load(IConfiguration? cfg = null)
    {
        var o = new AgentOptions();
        var env = (string k) => Environment.GetEnvironmentVariable(k) is { Length: > 0 } v ? v.Trim() : null;

        var regScan = OperatingSystem.IsWindows() ? ReadRegistry(ScanServerRegistryPath) : new Dictionary<string, string>();
        var regAgent = OperatingSystem.IsWindows() ? ReadRegistry(RegistryPath) : new Dictionary<string, string>();
        // Prefer ScanServer hive only for a real scan install — never just because ServerUrl was
        // also written under SOFTWARE\ArNet\ScanServer (dual-write repair scripts used to do that
        // and then endpoint agents lost LicenseKey from the Agent hive).
        var installedAsScan = string.Equals(
            global::ArNet.Agent.AgentInfo.ResolveServiceName(),
            global::ArNet.Agent.AgentInfo.ScanServerServiceName,
            StringComparison.OrdinalIgnoreCase);
        var roleHint = env("ARNET_AGENT_ROLE")
            ?? NonEmpty(regScan, "AgentRole")
            ?? NonEmpty(regAgent, "AgentRole");
        var preferScan = installedAsScan
            || string.Equals(roleHint, RoleScanServer, StringComparison.OrdinalIgnoreCase);
        var reg = preferScan && regScan.Count > 0 ? regScan : regAgent;
        var regFallback = preferScan ? regAgent : regScan;
        if (preferScan)
        {
            o.AgentRole = RoleScanServer;
            o.DataDir = env("ARNET_AGENT_DATA_DIR") ?? reg.GetValueOrDefault("DataDir") ?? DefaultScanServerDataDir();
        }
        else
        {
            o.DataDir = env("ARNET_AGENT_DATA_DIR") ?? cfg?["Agent:DataDir"] ?? reg.GetValueOrDefault("DataDir") ?? o.DataDir;
        }

        var file = FileConfig.Read(o.ConfigFile);

        string? pick(string envName, string regName, string fileName) =>
            env(envName)
            ?? NonEmpty(reg, regName)
            ?? NonEmpty(regFallback, regName)
            ?? (file.TryGetValue(fileName, out var f) && f.Length > 0 ? f.Trim() : null);

        var role = pick("ARNET_AGENT_ROLE", "AgentRole", "agent_role");
        if (!string.IsNullOrWhiteSpace(role))
            o.AgentRole = string.Equals(role, RoleScanServer, StringComparison.OrdinalIgnoreCase) ? RoleScanServer : RoleEndpoint;
        // Install directory wins over a stale AgentRole in the wrong hive (endpoint exe under …\Agent).
        if (!installedAsScan && o.IsScanServer && NonEmpty(regAgent, "LicenseKey") != null)
            o.AgentRole = RoleEndpoint;
        if (o.IsScanServer && (string.IsNullOrWhiteSpace(o.DataDir) || o.DataDir == DefaultDataDir()))
            o.DataDir = DefaultScanServerDataDir();

        var url = pick("ARNET_AGENT_SERVER_URL", "ServerUrl", "server_url");
        if (url != null && Uri.TryCreate(url.TrimEnd('/'), UriKind.Absolute, out var u)) o.ServerUrl = u;
        o.EnrollToken = pick("ARNET_AGENT_ENROLL_TOKEN", "EnrollToken", "enroll_token");
        o.LicenseKey = pick("ARNET_AGENT_LICENSE_KEY", "LicenseKey", "license_key");
        o.ServerCaFile = pick("ARNET_AGENT_SERVER_CA_FILE", "ServerCaFile", "server_ca_file");
        // Keep a private copy of the server CA in the (ACL-protected) data dir, so the agent keeps
        // working when the original file (e.g. C:\Temp\caddy-local-root.crt) is deleted after install.
        var localCa = Path.Combine(o.DataDir, "server-ca.crt");
        if (o.ServerCaFile != null)
        {
            try
            {
                if (File.Exists(o.ServerCaFile) && !string.Equals(Path.GetFullPath(o.ServerCaFile), Path.GetFullPath(localCa), StringComparison.OrdinalIgnoreCase))
                {
                    Directory.CreateDirectory(o.DataDir);
                    File.Copy(o.ServerCaFile, localCa, overwrite: true);
                }
            }
            catch (Exception) { }
            if (File.Exists(localCa)) o.ServerCaFile = localCa;
        }
        var pins = pick("ARNET_AGENT_SERVER_PIN", "ServerPin", "server_pin");
        o.ServerPins = ParsePins(pins);
        var tpm = pick("ARNET_AGENT_USE_TPM", "UseTpm", "use_tpm");
        if (tpm != null) o.UseTpm = !(tpm is "0" or "false" or "False" or "no");
        if (int.TryParse(env("ARNET_AGENT_HEARTBEAT_SEC"), out var hb) && hb >= 5) o.HeartbeatInterval = TimeSpan.FromSeconds(hb);
        if (int.TryParse(env("ARNET_AGENT_TELEMETRY_SEC"), out var tel) && tel >= 30) o.TelemetryInterval = TimeSpan.FromSeconds(tel);
        if (int.TryParse(env("ARNET_AGENT_PATCH_SCAN_SEC"), out var ps) && ps >= 300) o.PatchScanInterval = TimeSpan.FromSeconds(ps);
        o.SimulatedEventsFile = env("ARNET_AGENT_SIMULATED_EVENTS");
        var wuMock = env("ARNET_AGENT_WU_MOCK");
        o.WuMock = wuMock is "1" or "true" or "True" or "yes";
        return o;
    }

    internal static IReadOnlyList<string> ParsePins(string? s) =>
        string.IsNullOrWhiteSpace(s)
            ? Array.Empty<string>()
            : s.Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries)
               .Select(p => p.Replace(":", "").Trim().ToLowerInvariant())
               .Where(p => p.Length == 64 && p.All(Uri.IsHexDigit))
               .Distinct().ToArray();

    public List<string> Validate(bool requireToken)
    {
        var errs = new List<string>();
        if (ServerUrl == null) errs.Add("brak ServerUrl (np. https://panel.firma.pl:9443)");
        else if (ServerUrl.Scheme != Uri.UriSchemeHttps) errs.Add("ServerUrl musi używać https://");
        var hasLicense = !string.IsNullOrEmpty(LicenseKey);
        var hasToken = !string.IsNullOrEmpty(EnrollToken);
        if (requireToken && !hasLicense && !hasToken) errs.Add("brak LicenseKey (AR-…) lub EnrollToken (arnet-enr-…)");
        if (hasToken && !EnrollToken!.StartsWith("arnet-enr-", StringComparison.Ordinal)) errs.Add("EnrollToken musi zaczynać się od arnet-enr-");
        if (hasLicense && !LicenseKey!.StartsWith("AR-", StringComparison.OrdinalIgnoreCase)) errs.Add("LicenseKey musi zaczynać się od AR-");
        if (ServerCaFile != null && !File.Exists(ServerCaFile)) errs.Add($"plik ServerCaFile nie istnieje: {ServerCaFile}");
        return errs;
    }

    public string Describe() =>
        $"role={AgentRole}, server={ServerUrl}, data={DataDir}, ca_file={ServerCaFile ?? "(magazyn systemowy)"}, pins={ServerPins.Count}, tpm={UseTpm}, license={(string.IsNullOrEmpty(LicenseKey) ? "brak" : "ustawiony")}, token={(string.IsNullOrEmpty(EnrollToken) ? "brak" : "ustawiony")}";

    /// <summary>Removes the one-time enrollment token from all persistent sources.</summary>
    public void ForgetEnrollToken()
    {
        EnrollToken = null;
        FileConfig.Remove(ConfigFile, "enroll_token");
        if (OperatingSystem.IsWindows())
        {
            try
            {
                using var k = Registry.LocalMachine.OpenSubKey(RegistryPath, writable: true);
                k?.DeleteValue("EnrollToken", throwOnMissingValue: false);
            }
            catch (Exception) { /* best effort; token is one-time and already used */ }
            try
            {
                using var k = Registry.LocalMachine.OpenSubKey(ScanServerRegistryPath, writable: true);
                k?.DeleteValue("EnrollToken", throwOnMissingValue: false);
            }
            catch (Exception) { /* best effort */ }
        }
    }

    private static string? NonEmpty(Dictionary<string, string> reg, string name) =>
        reg.TryGetValue(name, out var v) && v.Length > 0 ? v.Trim() : null;

    private static Dictionary<string, string> ReadRegistry(string path)
    {
        var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (!OperatingSystem.IsWindows()) return d;
        try
        {
            using var k = Registry.LocalMachine.OpenSubKey(path);
            if (k == null) return d;
            foreach (var n in k.GetValueNames())
                if (k.GetValue(n) is string s) d[n] = s;
        }
        catch (Exception) { }
        return d;
    }
}
