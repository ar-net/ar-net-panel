using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ArNet.Agent.Api;
using ArNet.Agent.Security;
using Xunit;

namespace ArNet.Agent.Tests;

public class CommandVerifierTests
{
    [Fact]
    public void AcceptsValidSignatureAndRejectsReplay()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var spki = ecdsa.ExportSubjectPublicKeyInfo();
        var pubB64 = Convert.ToBase64String(spki);

        var payloadJson = "{\"kb\":\"KB1\"}";
        var payload = JsonDocument.Parse(payloadJson).RootElement;
        var id = "11111111-1111-1111-1111-111111111111";
        var agent = "22222222-2222-2222-2222-222222222222";
        var nonce = "nonce-" + Guid.NewGuid().ToString("N");
        var notBefore = DateTimeOffset.UtcNow.AddMinutes(-5);
        var expires = DateTimeOffset.UtcNow.AddHours(2);
        var canonical = CommandVerifier.Canonical(id, "wu_scan", agent, notBefore, expires, nonce, Encoding.UTF8.GetBytes(payloadJson));
        var digest = SHA256.HashData(Encoding.UTF8.GetBytes(canonical));
        var sig = Convert.ToBase64String(ecdsa.SignHash(digest, DSASignatureFormat.Rfc3279DerSequence));
        var cmd = new AgentCommand(id, "wu_scan", payload, nonce, notBefore, expires, sig);

        Assert.True(CommandVerifier.Verify(pubB64, agent, cmd, out var err), err);
        Assert.False(CommandVerifier.Verify(pubB64, agent, cmd, out _), "replay must fail");
    }

    [Fact]
    public void RejectsTamperedPayload()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pubB64 = Convert.ToBase64String(ecdsa.ExportSubjectPublicKeyInfo());
        var payloadJson = "{\"kb\":\"KB1\"}";
        var id = Guid.NewGuid().ToString();
        var agent = Guid.NewGuid().ToString();
        var nonce = Guid.NewGuid().ToString("N");
        var notBefore = DateTimeOffset.UtcNow.AddMinutes(-1);
        var expires = DateTimeOffset.UtcNow.AddHours(1);
        var canonical = CommandVerifier.Canonical(id, "wu_install", agent, notBefore, expires, nonce, Encoding.UTF8.GetBytes(payloadJson));
        var sig = Convert.ToBase64String(ecdsa.SignHash(SHA256.HashData(Encoding.UTF8.GetBytes(canonical)), DSASignatureFormat.Rfc3279DerSequence));
        var bad = JsonDocument.Parse("{\"kb\":\"KB2\"}").RootElement;
        var cmd = new AgentCommand(id, "wu_install", bad, nonce, notBefore, expires, sig);
        Assert.False(CommandVerifier.Verify(pubB64, agent, cmd, out _));
    }
}
