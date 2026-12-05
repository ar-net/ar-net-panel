using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using ArNet.Agent.Api;
using ArNet.Agent.Configuration;
using ArNet.Agent.Update;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace ArNet.Agent.Tests;

public sealed class UpdateSignatureTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "arnet-update-test-" + Guid.NewGuid());

    public UpdateSignatureTests() => Directory.CreateDirectory(_dir);
    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private string PathFor(string name) => Path.Combine(_dir, name);

    [Fact]
    public void ResolvePublisherKeyPathPrefersExistingFileAcrossRoots()
    {
        var data = PathFor("data");
        Directory.CreateDirectory(data);
        Assert.Null(SelfUpdater.ResolvePublisherKeyPath(data));
        File.WriteAllText(Path.Combine(data, SelfUpdater.PublisherKeyFile), "-----BEGIN PUBLIC KEY-----\nM\n-----END PUBLIC KEY-----");
        Assert.Equal(Path.Combine(data, SelfUpdater.PublisherKeyFile), SelfUpdater.ResolvePublisherKeyPath(data));
    }

    [Fact]
    public void AcceptsOpenSslDerSignature()
    {
        var key = PathFor("public.pem");
        var data = PathFor("package.zip");
        File.WriteAllText(key, """
            -----BEGIN PUBLIC KEY-----
            MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEIpgkZHVtee2ZlsJ8EAaq3+xz4/Wg
            431I7XsZW6RoSL3FHtPlyyr1BzYNHzyhuJw6CsVLBELckHD3x+zdcZAn+g==
            -----END PUBLIC KEY-----
            """);
        File.WriteAllText(data, "OpenSSL ECDSA interop test");
        const string signature = "MEQCIBsOCVhRoL+Uq25Dh2WoIni9YliWef2+cgTdGJdHJ/cEAiBqpS9lOk7zTBPnor6flkrLkg0OZMN89fUUcenbB99bGQ==";
        Assert.True(SelfUpdater.VerifyPackage(data, key, signature));
        File.AppendAllText(data, "!");
        Assert.False(SelfUpdater.VerifyPackage(data, key, signature));
    }

    [Fact]
    public void RejectsUntrustedOrInvalidSignatureBeforeExtraction()
    {
        using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var key = PathFor("public.pem");
        var zip = PathFor("package.zip");
        var exe = PathFor("new.exe");
        var executable = Environment.GetEnvironmentVariable("ARNET_TEST_PUBLISHED_EXE") ?? typeof(SelfUpdater).Assembly.Location;
        using (var archive = ZipFile.Open(zip, ZipArchiveMode.Create))
        {
            archive.CreateEntryFromFile(executable, "ArNetAgent.exe");
            using var marker = new StreamWriter(archive.CreateEntry("update-format.txt").Open(), new System.Text.UTF8Encoding(false));
            marker.Write(SelfUpdater.UpdateFormat);
        }
        var signature = Convert.ToBase64String(signer.SignData(File.ReadAllBytes(zip), HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
        File.WriteAllText(key, other.ExportSubjectPublicKeyInfoPem());
        Assert.False(SelfUpdater.VerifyAndExtract(zip, key, signature, exe).ok);
        Assert.False(File.Exists(exe));
        File.WriteAllText(key, signer.ExportSubjectPublicKeyInfoPem());
        Assert.False(SelfUpdater.VerifyAndExtract(zip, key, "not base64", exe).ok);
        Assert.False(SelfUpdater.VerifyAndExtract(zip, PathFor("missing.pem"), signature, exe).ok);
        Assert.False(File.Exists(exe));
        var result = SelfUpdater.VerifyAndExtract(zip, key, signature, exe);
        Assert.True(result.ok, result.error);
        Assert.True(File.Exists(exe));
    }

    [Fact]
    public void RejectsOtherCurvesPrivateKeysAndLegacyPackage()
    {
        using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var wrongCurve = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var key = PathFor("public.pem");
        var zip = PathFor("package.zip");
        var exe = PathFor("new.exe");
        using (var archive = ZipFile.Open(zip, ZipArchiveMode.Create))
        using (var entry = archive.CreateEntry("ArNetAgent.exe").Open())
            entry.Write(new byte[2048]);
        var signature = Convert.ToBase64String(signer.SignData(File.ReadAllBytes(zip), HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
        File.WriteAllText(key, wrongCurve.ExportSubjectPublicKeyInfoPem());
        Assert.False(SelfUpdater.VerifyAndExtract(zip, key, signature, exe).ok);
        File.WriteAllText(key, signer.ExportECPrivateKeyPem());
        Assert.False(SelfUpdater.VerifyAndExtract(zip, key, signature, exe).ok);
        File.WriteAllText(key, signer.ExportSubjectPublicKeyInfoPem());
        Assert.False(SelfUpdater.VerifyAndExtract(zip, key, signature, exe).ok);
        Assert.False(File.Exists(exe));
    }

    [Fact]
    public async Task ServerChosenHashCannotAuthorizeUnsignedPackage()
    {
        using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        File.WriteAllText(PathFor(SelfUpdater.PublisherKeyFile), signer.ExportSubjectPublicKeyInfoPem());
        var untrusted = new byte[2048];
        RandomNumberGenerator.Fill(untrusted);
        var handler = new PackageHandler(untrusted);
        using var client = new AgentApiClient(new HttpClient(handler) { BaseAddress = new Uri("https://example.test/") });
        var options = new AgentOptions { DataDir = _dir };
        var hash = Convert.ToHexString(SHA256.HashData(untrusted));
        var badSignature = Convert.ToBase64String(signer.SignData(new byte[] { 1 }, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
        using var missing = JsonDocument.Parse(JsonSerializer.Serialize(new { sha256 = hash, force = true }));
        Assert.False((await SelfUpdater.RunAsync(client, missing.RootElement, options, NullLogger.Instance, CancellationToken.None)).ok);
        Assert.Equal(0, handler.Requests);
        using var payload = JsonDocument.Parse(JsonSerializer.Serialize(new { sha256 = hash, package_signature = badSignature, force = true, download_path = "https://evil.example/" }));
        Assert.False((await SelfUpdater.RunAsync(client, payload.RootElement, options, NullLogger.Instance, CancellationToken.None)).ok);
        Assert.Equal("/agent/v1/package/download", handler.RequestPath);
        Assert.False(File.Exists(PathFor("update/ArNetAgent.exe")));
    }

    private sealed class PackageHandler(byte[] package) : HttpMessageHandler
    {
        public int Requests { get; private set; }
        public string? RequestPath { get; private set; }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests++;
            RequestPath = request.RequestUri?.AbsolutePath;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(package) });
        }
    }
}
