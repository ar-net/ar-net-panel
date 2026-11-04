using System.Security.Cryptography.X509Certificates;

namespace ArNet.Agent.Security;

/// <summary>A freshly generated key pair awaiting a certificate from the server.</summary>
public sealed record PendingKey(string KeyName, string CsrPem);

/// <summary>Client (mTLS) key + certificate storage.</summary>
public interface IClientCertificateStore
{
    /// <summary>Generates a new non-exportable key (Windows: CNG machine key, TPM when available) and a CSR.</summary>
    PendingKey CreateKeyAndCsr(string hostname);

    /// <summary>Binds the issued certificate to the pending key and persists it; returns the thumbprint.</summary>
    string Install(PendingKey key, string certPem, string caChainPem);

    /// <summary>Loads the certificate (with private key) for mTLS, or null.</summary>
    X509Certificate2? Load(string thumbprint, string keyName);

    /// <summary>Removes a certificate and its key (after renewal or re-enrollment).</summary>
    void Remove(string? thumbprint, string? keyName);
}
