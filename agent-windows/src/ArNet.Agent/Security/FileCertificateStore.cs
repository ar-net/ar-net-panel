using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ArNet.Agent.Configuration;

namespace ArNet.Agent.Security;

/// <summary>
/// Developer / simulation mode (Linux, macOS): key and certificate as PEM files (0600) in the data dir.
/// NOT used on Windows — production agents keep the key non-exportable in CNG/TPM.
/// </summary>
public sealed class FileCertificateStore : IClientCertificateStore
{
    private readonly AgentOptions _o;
    public FileCertificateStore(AgentOptions o) { _o = o; Directory.CreateDirectory(o.DataDir); }

    private string KeyPath(string name) => Path.Combine(_o.DataDir, name + ".key.pem");
    private string CertPath(string name) => Path.Combine(_o.DataDir, name + ".crt.pem");

    private static void WritePrivate(string path, string content)
    {
        var tmp = path + ".tmp";
        File.WriteAllText(tmp, content);
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(tmp, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        File.Move(tmp, path, overwrite: true);
    }

    public PendingKey CreateKeyAndCsr(string hostname)
    {
        var name = "agent-" + Guid.NewGuid().ToString("N")[..12];
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        WritePrivate(KeyPath(name), ecdsa.ExportPkcs8PrivateKeyPem());
        var req = new CertificateRequest(new X500DistinguishedName("CN=" + hostname), ecdsa, HashAlgorithmName.SHA256);
        return new PendingKey(name, req.CreateSigningRequestPem());
    }

    public string Install(PendingKey key, string certPem, string caChainPem)
    {
        WritePrivate(CertPath(key.KeyName), certPem);
        File.WriteAllText(Path.Combine(_o.DataDir, "agent-ca.pem"), caChainPem);
        using var c = X509Certificate2.CreateFromPem(certPem);
        return c.Thumbprint;
    }

    public X509Certificate2? Load(string thumbprint, string keyName)
    {
        if (!File.Exists(CertPath(keyName)) || !File.Exists(KeyPath(keyName))) return null;
        using var tmp = X509Certificate2.CreateFromPemFile(CertPath(keyName), KeyPath(keyName));
        if (!string.Equals(tmp.Thumbprint, thumbprint, StringComparison.OrdinalIgnoreCase)) return null;
        // Re-import so SslStream gets a key handle usable on every platform.
        return new X509Certificate2(tmp.Export(X509ContentType.Pkcs12));
    }

    public void Remove(string? thumbprint, string? keyName)
    {
        if (string.IsNullOrEmpty(keyName)) return;
        foreach (var p in new[] { KeyPath(keyName), CertPath(keyName) })
            try { File.Delete(p); } catch (Exception) { }
    }
}
