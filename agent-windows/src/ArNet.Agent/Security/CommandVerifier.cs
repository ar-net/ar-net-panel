using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ArNet.Agent.Api;

namespace ArNet.Agent.Security;

/// <summary>
/// Verifies ECDSA P-256 command envelopes using the server_sign_pubkey from enroll/heartbeat.
/// Canonical form: id|type|agent_id|issued_at|expires_at|nonce|sha256(payload) (UTC RFC3339).
/// </summary>
public static class CommandVerifier
{
    private static readonly HashSet<string> SeenNonces = new(StringComparer.Ordinal);
    private static readonly object Gate = new();

    public static string Canonical(string id, string type, string agentId, DateTimeOffset notBefore, DateTimeOffset expiresAt, string nonce, ReadOnlySpan<byte> payload)
    {
        var hash = Convert.ToHexString(SHA256.HashData(payload)).ToLowerInvariant();
        return string.Join('|',
            id,
            type,
            agentId,
            notBefore.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'"),
            expiresAt.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'"),
            nonce,
            hash);
    }

    public static bool Verify(string? publicKeyB64OrPem, string agentId, AgentCommand cmd, out string error)
    {
        error = "";
        if (string.IsNullOrWhiteSpace(publicKeyB64OrPem))
        {
            error = "brak server_sign_pubkey";
            return false;
        }
        if (string.IsNullOrWhiteSpace(cmd.Signature))
        {
            error = "brak podpisu komendy";
            return false;
        }
        if (cmd.ExpiresAt <= DateTimeOffset.UtcNow)
        {
            error = "komenda wygasła";
            return false;
        }
        if (cmd.NotBefore > DateTimeOffset.UtcNow.AddMinutes(5))
        {
            error = "komenda jeszcze nieaktywna";
            return false;
        }

        byte[] payload;
        try
        {
            payload = JsonSerializer.SerializeToUtf8Bytes(cmd.Payload, ApiJson.Options);
            // Payload was already a JsonElement — re-serialize may change key order.
            // Prefer raw UTF-8 of the element's GetRawText for canonical hash.
            payload = Encoding.UTF8.GetBytes(cmd.Payload.GetRawText());
        }
        catch (Exception ex)
        {
            error = "payload: " + ex.Message;
            return false;
        }

        byte[] spki;
        try { spki = DecodePublicKey(publicKeyB64OrPem); }
        catch (Exception ex)
        {
            error = "klucz publiczny: " + ex.Message;
            return false;
        }

        byte[] sig;
        try { sig = Convert.FromBase64String(cmd.Signature); }
        catch
        {
            error = "podpis nie jest Base64";
            return false;
        }

        var canonical = Canonical(cmd.Id, cmd.Type, agentId, cmd.NotBefore, cmd.ExpiresAt, cmd.Nonce, payload);
        var digest = SHA256.HashData(Encoding.UTF8.GetBytes(canonical));
        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(spki, out _);
            if (ecdsa.ExportParameters(false).Curve.Oid?.Value != "1.2.840.10045.3.1.7")
            {
                error = "wymagany ECDSA P-256";
                return false;
            }
            if (!ecdsa.VerifyHash(digest, sig, DSASignatureFormat.Rfc3279DerSequence))
            {
                error = "nieprawidłowy podpis komendy";
                return false;
            }
        }
        catch (Exception ex)
        {
            error = "weryfikacja: " + ex.Message;
            return false;
        }

        lock (Gate)
        {
            if (!SeenNonces.Add(cmd.Nonce))
            {
                error = "nonce już użyty (replay)";
                return false;
            }
            if (SeenNonces.Count > 4096)
            {
                SeenNonces.Clear();
                SeenNonces.Add(cmd.Nonce);
            }
        }
        return true;
    }

    internal static byte[] DecodePublicKey(string s)
    {
        s = s.Trim();
        if (s.Contains("BEGIN", StringComparison.Ordinal))
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportFromPem(s);
            return ecdsa.ExportSubjectPublicKeyInfo();
        }
        return Convert.FromBase64String(s);
    }
}
