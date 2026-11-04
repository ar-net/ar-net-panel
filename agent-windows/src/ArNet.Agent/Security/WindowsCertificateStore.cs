using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ArNet.Agent.Configuration;

namespace ArNet.Agent.Security;

/// <summary>
/// Windows: ECDSA P-256 key persisted in the machine key store, NON-EXPORTABLE.
/// Microsoft Platform Crypto Provider (TPM 2.0) is tried first when UseTpm=true, then the
/// Microsoft Software Key Storage Provider. The certificate goes to LocalMachine\My.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsCertificateStore : IClientCertificateStore
{
    private readonly AgentOptions _o;
    private readonly ILogger<WindowsCertificateStore> _log;

    public WindowsCertificateStore(AgentOptions o, ILogger<WindowsCertificateStore> log) { _o = o; _log = log; }

    public PendingKey CreateKeyAndCsr(string hostname)
    {
        var name = "ArNetAgent-" + Guid.NewGuid().ToString("N");
        CngKey? key = null;
        if (_o.UseTpm)
        {
            try { key = Create(name, CngProvider.MicrosoftPlatformCryptoProvider); _log.LogInformation("Klucz agenta utworzony w TPM (Platform Crypto Provider)."); }
            catch (CryptographicException ex) { _log.LogWarning("TPM niedostępny ({Msg}) — używam Software KSP.", ex.Message); }
        }
        key ??= Create(name, CngProvider.MicrosoftSoftwareKeyStorageProvider);
        using (key)
        using (var ecdsa = new ECDsaCng(key))
        {
            var req = new CertificateRequest(new X500DistinguishedName("CN=" + hostname), ecdsa, HashAlgorithmName.SHA256);
            return new PendingKey(name, req.CreateSigningRequestPem());
        }
    }

    private static CngKey Create(string name, CngProvider provider) =>
        CngKey.Create(CngAlgorithm.ECDsaP256, name, new CngKeyCreationParameters
        {
            Provider = provider,
            ExportPolicy = CngExportPolicies.None,
            KeyCreationOptions = CngKeyCreationOptions.MachineKey | CngKeyCreationOptions.OverwriteExistingKey,
            KeyUsage = CngKeyUsages.Signing,
        });

    private static CngKey Open(string name)
    {
        foreach (var p in new[] { CngProvider.MicrosoftPlatformCryptoProvider, CngProvider.MicrosoftSoftwareKeyStorageProvider })
        {
            try { return CngKey.Open(name, p, CngKeyOpenOptions.MachineKey); }
            catch (CryptographicException) { }
        }
        throw new CryptographicException($"Nie znaleziono klucza {name}");
    }

    public string Install(PendingKey pending, string certPem, string caChainPem)
    {
        using var cert = X509Certificate2.CreateFromPem(certPem);
        using var key = Open(pending.KeyName);
        using var ecdsa = new ECDsaCng(key);
        // Persisted CNG key => the certificate stores a reference (CERT_KEY_PROV_INFO), the key never leaves the KSP/TPM.
        using var withKey = cert.CopyWithPrivateKey(ecdsa);
        using (var store = new X509Store(StoreName.My, StoreLocation.LocalMachine))
        {
            store.Open(OpenFlags.ReadWrite);
            store.Add(withKey);
        }
        return withKey.Thumbprint;
    }

    public X509Certificate2? Load(string thumbprint, string keyName)
    {
        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        var found = store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, validOnly: false);
        var c = found.Count > 0 ? found[0] : null;
        return c is { HasPrivateKey: true } ? c : null;
    }

    public void Remove(string? thumbprint, string? keyName)
    {
        try
        {
            if (!string.IsNullOrEmpty(thumbprint))
            {
                using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
                store.Open(OpenFlags.ReadWrite);
                foreach (var c in store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, false)) store.Remove(c);
            }
            if (!string.IsNullOrEmpty(keyName))
            {
                using var k = Open(keyName);
                k.Delete();
            }
        }
        catch (Exception ex) { _log.LogWarning("Nie udało się usunąć starego certyfikatu/klucza: {Msg}", ex.Message); }
    }
}
