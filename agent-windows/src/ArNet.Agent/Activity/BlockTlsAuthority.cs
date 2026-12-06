using System.Collections.Concurrent;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ArNet.Agent.Configuration;

namespace ArNet.Agent.Activity;

/// <summary>
/// Local CA used to terminate HTTPS for hosts-file sinkholed domains so the browser
/// shows the block HTML page instead of a certificate error (Axence-style substitute).
/// CA is persisted under ProgramData and installed into LocalMachine\Root.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class BlockTlsAuthority : IDisposable
{
    private const string CaSubject = "CN=Ar-Net WWW Block CA";
    private const string PfxName = "block-ca.pfx";
    private static readonly object Gate = new();
    private static BlockTlsAuthority? Instance;

    private readonly ILogger _log;
    private readonly X509Certificate2 _ca;
    private readonly ConcurrentDictionary<string, X509Certificate2> _leafs =
        new(StringComparer.OrdinalIgnoreCase);

    private BlockTlsAuthority(X509Certificate2 ca, ILogger log)
    {
        _ca = ca;
        _log = log;
    }

    public static BlockTlsAuthority GetOrCreate(ILogger log)
    {
        lock (Gate)
        {
            if (Instance is not null) return Instance;
            var ca = LoadOrCreateCa(log);
            EnsureTrustedRoot(ca, log);
            Instance = new BlockTlsAuthority(ca, log);
            return Instance;
        }
    }

    public X509Certificate2 GetLeaf(string? hostName)
    {
        var host = NormalizeHost(hostName);
        return _leafs.GetOrAdd(host, IssueLeaf);
    }

    private X509Certificate2 IssueLeaf(string host)
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest($"CN={host}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName(host);
        req.CertificateExtensions.Add(san.Build());
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));

        var notBefore = DateTimeOffset.UtcNow.AddDays(-1);
        var notAfter = DateTimeOffset.UtcNow.AddDays(60);
        // Leaf must not outlive the CA.
        if (notAfter > _ca.NotAfter) notAfter = _ca.NotAfter.AddMinutes(-5);

        var serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        using var issued = req.Create(_ca, notBefore, notAfter, serial);
        using var withKey = issued.CopyWithPrivateKey(rsa);
        // MachineKeySet (not EphemeralKeySet): Schannel server-side SslStream needs a
        // persisted machine key — ephemeral keys abort the HTTPS handshake (Firefox
        // PR_END_OF_FILE_ERROR / Chrome ERR_CONNECTION_CLOSED) so the block HTML never shows.
        var leaf = new X509Certificate2(
            withKey.Export(X509ContentType.Pfx),
            (string?)null,
            X509KeyStorageFlags.Exportable | X509KeyStorageFlags.MachineKeySet | X509KeyStorageFlags.PersistKeySet);

        if (_leafs.Count > 512)
        {
            foreach (var old in _leafs.Keys.Take(64).ToList())
            {
                if (_leafs.TryRemove(old, out var doomed))
                    try { doomed.Dispose(); } catch { /* ignore */ }
            }
        }

        _log.LogDebug("BlockTlsAuthority: issued leaf for {Host}", host);
        return leaf;
    }

    private static string NormalizeHost(string? hostName)
    {
        var h = (hostName ?? "").Trim().TrimEnd('.');
        if (h.Contains(':', StringComparison.Ordinal))
            h = h.Split(':')[0];
        h = h.Trim().ToLowerInvariant();
        if (h.Length == 0 || h.Equals("unknown", StringComparison.Ordinal))
            return "blocked.local";
        if (h.Length > 253) h = h[..253];
        return h;
    }

    private static X509Certificate2 LoadOrCreateCa(ILogger log)
    {
        var dir = AgentOptions.DefaultDataDir();
        Directory.CreateDirectory(dir);
        var path = Path.Combine(dir, PfxName);
        if (File.Exists(path))
        {
            try
            {
                var loaded = new X509Certificate2(
                    path, (string?)null,
                    X509KeyStorageFlags.Exportable | X509KeyStorageFlags.PersistKeySet | X509KeyStorageFlags.MachineKeySet);
                if (loaded.HasPrivateKey && loaded.NotAfter > DateTime.UtcNow.AddDays(30))
                {
                    log.LogInformation("BlockTlsAuthority: loaded CA {Thumb}", loaded.Thumbprint);
                    return loaded;
                }
                loaded.Dispose();
            }
            catch (Exception ex)
            {
                log.LogWarning(ex, "BlockTlsAuthority: corrupt CA PFX, recreating");
            }
        }

        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest(CaSubject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature, true));
        using var self = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(10));
        var ca = new X509Certificate2(
            self.Export(X509ContentType.Pfx),
            (string?)null,
            X509KeyStorageFlags.Exportable | X509KeyStorageFlags.PersistKeySet | X509KeyStorageFlags.MachineKeySet);
        File.WriteAllBytes(path, ca.Export(X509ContentType.Pfx));
        try
        {
            // Restrict PFX to SYSTEM / Administrators when possible.
            var psi = new System.Diagnostics.ProcessStartInfo
            {
                FileName = "icacls",
                Arguments = "\"" + path + "\" /inheritance:r /grant:r \"SYSTEM:(F)\" /grant:r \"Administrators:(F)\"",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            using var p = System.Diagnostics.Process.Start(psi);
            p?.WaitForExit(5000);
        }
        catch { /* best-effort ACL */ }

        log.LogInformation("BlockTlsAuthority: created CA {Thumb} at {Path}", ca.Thumbprint, path);
        return ca;
    }

    private static void EnsureTrustedRoot(X509Certificate2 ca, ILogger log)
    {
        using var pub = new X509Certificate2(ca.Export(X509ContentType.Cert));
        InstallRoot(StoreLocation.LocalMachine, pub, log);
        // Interactive browsers (and some Edge modes) also read CurrentUser\Root.
        try { InstallRoot(StoreLocation.CurrentUser, pub, log); } catch { /* service session may lack CU profile */ }
        TryEnableFirefoxEnterpriseRoots(log);
        TryDisableBrowserDoh(log);
    }

    private static void InstallRoot(StoreLocation loc, X509Certificate2 pub, ILogger log)
    {
        try
        {
            using var store = new X509Store(StoreName.Root, loc);
            store.Open(OpenFlags.ReadWrite);
            var found = store.Certificates.Find(X509FindType.FindByThumbprint, pub.Thumbprint, validOnly: false);
            if (found.Count > 0) return;
            store.Add(pub);
            log.LogInformation("BlockTlsAuthority: installed CA into {Loc}\\Root ({Thumb})", loc, pub.Thumbprint);
        }
        catch (Exception ex)
        {
            log.LogWarning(ex, "BlockTlsAuthority: failed to install CA into {Loc}\\Root", loc);
        }
    }

    /// <summary>Firefox ignores Windows Root unless enterprise roots are enabled.</summary>
    private static void TryEnableFirefoxEnterpriseRoots(ILogger log)
    {
        try
        {
            var pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            var pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
            foreach (var root in new[]
                     {
                         Path.Combine(pf, "Mozilla Firefox"),
                         Path.Combine(pf86, "Mozilla Firefox"),
                         Path.Combine(pf, "Firefox"),
                     })
            {
                if (!Directory.Exists(root)) continue;
                var dist = Path.Combine(root, "distribution");
                Directory.CreateDirectory(dist);
                var path = Path.Combine(dist, "policies.json");
                const string json =
                    "{\n  \"policies\": {\n    \"Certificates\": {\n      \"ImportEnterpriseRoots\": true\n    }\n  }\n}\n";
                if (File.Exists(path))
                {
                    var cur = File.ReadAllText(path);
                    if (cur.Contains("ImportEnterpriseRoots", StringComparison.Ordinal)) continue;
                }
                File.WriteAllText(path, json);
                log.LogInformation("BlockTlsAuthority: enabled Firefox ImportEnterpriseRoots at {Path}", path);
            }
        }
        catch (Exception ex)
        {
            log.LogDebug(ex, "BlockTlsAuthority: Firefox enterprise roots policy skipped");
        }
    }

    /// <summary>
    /// Turn off Chrome/Edge Secure DNS so hosts/NRPT sinkhole reaches the local HTTPS block page.
    /// </summary>
    private static void TryDisableBrowserDoh(ILogger log)
    {
        if (!OperatingSystem.IsWindows()) return;
        try
        {
            foreach (var path in new[]
                     {
                         @"SOFTWARE\Policies\Google\Chrome",
                         @"SOFTWARE\Policies\Microsoft\Edge",
                     })
            {
                using var key = Microsoft.Win32.Registry.LocalMachine.CreateSubKey(path);
                if (key is null) continue;
                key.SetValue("DnsOverHttpsMode", "off", Microsoft.Win32.RegistryValueKind.String);
            }
            log.LogInformation("BlockTlsAuthority: disabled Chrome/Edge DnsOverHttpsMode via policy");
        }
        catch (Exception ex)
        {
            log.LogDebug(ex, "BlockTlsAuthority: browser DoH policy skipped");
        }
    }

    public void Dispose()
    {
        foreach (var kv in _leafs)
            try { kv.Value.Dispose(); } catch { /* ignore */ }
        _leafs.Clear();
        try { _ca.Dispose(); } catch { /* ignore */ }
    }
}
