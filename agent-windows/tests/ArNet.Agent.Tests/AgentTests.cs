using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using ArNet.Agent.Api;
using ArNet.Agent.Configuration;
using ArNet.Agent.Inventory;
using ArNet.Agent.Security;
using ArNet.Agent.Telemetry;
using ArNet.Agent.Update;
using Xunit;

namespace ArNet.Agent.Tests;

public class AgentTests
{
    [Fact]
    public void PinsAreNormalized()
    {
        var hex = new string('a', 64);
        var pins = AgentOptions.ParsePins($" {hex.ToUpperInvariant()} ; zz , {string.Join(":", Enumerable.Repeat("bb", 32))}");
        Assert.Equal(2, pins.Count);
        Assert.Contains(hex, pins);
        Assert.Contains(new string('b', 64), pins);
    }

    [Theory]
    [InlineData("WIN-SRV01", "WIN-SRV01")]
    [InlineData("KANC WS 015", "KANCWS015")]
    [InlineData("-x", "host--x")]
    public void HostnameSanitized(string input, string expected) => Assert.Equal(expected, InventoryCollector.SanitizeHost(input));

    [Fact]
    public void ValidateRequiresHttpsAndToken()
    {
        var o = new AgentOptions { ServerUrl = new Uri("http://panel:8443") };
        var errs = o.Validate(requireToken: true);
        Assert.Contains(errs, e => e.Contains("https"));
        Assert.Contains(errs, e => e.Contains("EnrollToken"));
    }

    [Fact]
    public void EnrollRequestUsesServerFieldNames()
    {
        var json = JsonSerializer.Serialize(new EnrollRequest("arnet-enr-x", "AR-ABCDE-FGHIJ-KLMNO-PQRST", "csr", "h", "g", "os", "0.2.0"), ApiJson.Options);
        foreach (var f in new[] { "enrollment_token", "license_key", "csr_pem", "hostname", "machine_guid", "os_version", "agent_version" })
            Assert.Contains($"\"{f}\"", json);
    }

    private static (X509Certificate2 root, X509Certificate2 leaf) Chain(string host)
    {
        using var rk = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var rr = new CertificateRequest("CN=Test Root", rk, HashAlgorithmName.SHA256);
        rr.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        rr.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        var root = rr.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
        using var lk = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var lr = new CertificateRequest("CN=" + host, lk, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder(); san.AddDnsName(host);
        lr.CertificateExtensions.Add(san.Build());
        lr.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
        var leaf = lr.Create(root, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30), new byte[] { 1, 2, 3, 4 });
        return (root, leaf);
    }

    [Fact]
    public void CustomRootAndPin()
    {
        var (root, leaf) = Chain("panel.test");
        var dir = Directory.CreateTempSubdirectory();
        var ca = Path.Combine(dir.FullName, "root.crt");
        File.WriteAllText(ca, root.ExportCertificatePem());
        var pin = ServerCertificateValidator.SpkiSha256(root);

        Assert.True(new ServerCertificateValidator(ca, new[] { pin }).Validate(null, leaf, null, SslPolicyErrors.RemoteCertificateChainErrors));
        Assert.True(new ServerCertificateValidator(ca, Array.Empty<string>()).Validate(null, leaf, null, SslPolicyErrors.RemoteCertificateChainErrors));
        Assert.False(new ServerCertificateValidator(ca, new[] { new string('0', 64) }).Validate(null, leaf, null, SslPolicyErrors.RemoteCertificateChainErrors));
        Assert.False(new ServerCertificateValidator(ca, new[] { pin }).Validate(null, leaf, null, SslPolicyErrors.RemoteCertificateNameMismatch));

        var (otherRoot, _) = Chain("x");
        var ca2 = Path.Combine(dir.FullName, "other.crt");
        File.WriteAllText(ca2, otherRoot.ExportCertificatePem());
        Assert.False(new ServerCertificateValidator(ca2, Array.Empty<string>()).Validate(null, leaf, null, SslPolicyErrors.RemoteCertificateChainErrors));
        // without a CA file, chain errors are never ignored
        Assert.False(new ServerCertificateValidator(null, new[] { pin }).Validate(null, leaf, null, SslPolicyErrors.RemoteCertificateChainErrors));
    }

    [Theory]
    [InlineData(4625, "medium")]
    [InlineData(4740, "high")]
    [InlineData(4624, "info")]
    public void SecuritySeverityMapping(int id, string sev) => Assert.Equal(sev, SecurityLogCollector.SeverityFor(id));

    [Fact]
    public void ExtractKbFromTitle()
    {
        Assert.Equal("KB5034439", PatchCollector.ExtractKb("2024-01 Cumulative Update for Windows 11 (KB5034439)"));
        Assert.Null(PatchCollector.ExtractKb("Definition Update for Windows Defender"));
    }

    [Theory]
    [InlineData("0.4.1", "0.4.2", -1)]
    [InlineData("0.4.2", "0.4.2", 0)]
    [InlineData("0.5.0", "0.4.2", 1)]
    public void SelfUpdateVersionCompare(string a, string b, int want) => Assert.Equal(want, Math.Sign(SelfUpdater.CompareVersion(a, b)));

    [Fact]
    public void SimulatedSecurityEventsFile()
    {
        var path = Path.Combine(Path.GetTempPath(), "arnet-sim-" + Guid.NewGuid().ToString("N") + ".json");
        File.WriteAllText(path, """{"security_events":[{"event_id":4625,"time_created":"2026-11-18T12:00:00Z","account":"STRAZ\\admin","source_ip":"192.168.2.10","logon_type":10,"severity":"medium"}]}""");
        try
        {
            var (sec, _) = SecurityLogCollector.FromSimulatedFile(path);
            Assert.Single(sec);
            Assert.Equal(4625, sec[0].EventId);
            Assert.Equal("STRAZ\\admin", sec[0].Account);
            Assert.Equal(10, sec[0].LogonType);
        }
        finally { File.Delete(path); }
    }
}
