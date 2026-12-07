using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace ArNet.Agent.Security;

/// <summary>
/// Validates the panel's TLS certificate on :9443.
///  - ServerCaFile set  → chain must build to THAT root only (custom root trust; e.g. Caddy "tls internal" root).
///  - otherwise         → normal Windows trust store validation (e.g. Let's Encrypt).
///  - ServerPins set    → additionally, the SHA-256 of the SubjectPublicKeyInfo of at least one certificate
///                        in the validated chain must match a pin (hex). Host name must always match.
/// No fallback, no "accept any certificate" switch.
/// </summary>
public sealed class ServerCertificateValidator
{
    private readonly X509Certificate2? _root;
    private readonly HashSet<string> _pins;

    public ServerCertificateValidator(string? caFile, IEnumerable<string> pins)
    {
        if (!string.IsNullOrEmpty(caFile))
        {
            var col = new X509Certificate2Collection();
            col.ImportFromPemFile(caFile);
            _root = col.Count > 0 ? col[^1] : throw new InvalidOperationException($"Brak certyfikatu w {caFile}");
        }
        _pins = new HashSet<string>(pins, StringComparer.OrdinalIgnoreCase);
    }

    public static string SpkiSha256(X509Certificate2 c) =>
        Convert.ToHexString(SHA256.HashData(c.PublicKey.ExportSubjectPublicKeyInfo())).ToLowerInvariant();

    public bool Validate(object? sender, X509Certificate? certificate, X509Chain? chain, SslPolicyErrors errors)
    {
        if (certificate == null) return false;
        if ((errors & (SslPolicyErrors.RemoteCertificateNameMismatch | SslPolicyErrors.RemoteCertificateNotAvailable)) != 0) return false;
        using var leaf = new X509Certificate2(certificate);
        IEnumerable<X509Certificate2> validated;
        if (_root != null)
        {
            using var ch = new X509Chain();
            ch.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            ch.ChainPolicy.CustomTrustStore.Add(_root);
            ch.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck; // private CA without CRL/OCSP
            ch.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
            if (chain != null)
            {
                ch.ChainPolicy.ExtraStore.AddRange(chain.ChainPolicy.ExtraStore);
                foreach (var e in chain.ChainElements) ch.ChainPolicy.ExtraStore.Add(e.Certificate);
            }
            ch.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1")); // serverAuth
            if (!ch.Build(leaf)) return false;
            validated = ch.ChainElements.Select(e => e.Certificate).ToList();
        }
        else
        {
            if (errors != SslPolicyErrors.None || chain == null) return false;
            validated = chain.ChainElements.Select(e => e.Certificate).ToList();
        }
        return _pins.Count == 0 || validated.Any(c => _pins.Contains(SpkiSha256(c)));
    }
}
