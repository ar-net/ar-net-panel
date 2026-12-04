using System.Reflection;
using System.Security.Cryptography;

namespace ArNet.Agent.Remote;

/// <summary>
/// Ensures <c>ArNetRemoteHelper.exe</c> sits next to the agent. Fresh MSI/ZIP installs
/// ship the file; OTA from ≤0.5.0 only replaces the agent exe, so we also embed the
/// helper and extract it on first remote-desktop use.
/// </summary>
internal static class RemoteHelperBootstrap
{
    private const string ResourceName = "ArNetRemoteHelper.exe";

    public static string? EnsureOnDisk(ILogger? log = null)
    {
        if (!OperatingSystem.IsWindows()) return null;
        var dir = Path.GetDirectoryName(Environment.ProcessPath)
                  ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "ArNet", "Agent");
        var path = Path.Combine(dir, ResourceName);
        try
        {
            var asm = Assembly.GetExecutingAssembly();
            using var stream = asm.GetManifestResourceStream(ResourceName);
            if (stream == null)
                return File.Exists(path) ? path : null;

            if (File.Exists(path) && new FileInfo(path).Length == stream.Length)
            {
                using var fs = File.OpenRead(path);
                var diskHash = SHA256.HashData(fs);
                stream.Position = 0;
                var embHash = SHA256.HashData(stream);
                if (diskHash.AsSpan().SequenceEqual(embHash))
                    return path;
            }

            stream.Position = 0;
            var tmp = path + ".tmp";
            using (var outFs = File.Create(tmp))
                stream.CopyTo(outFs);
            File.Copy(tmp, path, overwrite: true);
            try { File.Delete(tmp); } catch { /* ignore */ }
            log?.LogInformation("Extracted embedded {Helper} → {Path}", ResourceName, path);
            return path;
        }
        catch (Exception ex)
        {
            log?.LogWarning(ex, "Could not extract embedded remote helper");
            return File.Exists(path) ? path : null;
        }
    }
}
