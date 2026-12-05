using System.Drawing;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace ArNet.Agent.Activity;

/// <summary>
/// Captures a JPEG of the interactive console desktop (best-effort from service via user token).
/// </summary>
[SupportedOSPlatform("windows")]
public static class ScreenshotSampler
{
    public static ActivityScreenshotDto? TryCapture(string account, ILogger log)
    {
        try
        {
            var sessionId = (int)WTSGetActiveConsoleSessionId();
            if (sessionId is < 0 or unchecked((int)0xFFFFFFFF)) return null;
            if (!WTSQueryUserToken((uint)sessionId, out var token) || token == IntPtr.Zero)
                return null;
            try
            {
                if (!DuplicateTokenEx(token, 0x000F01FF, IntPtr.Zero, 2, 1, out var dup) || dup == IntPtr.Zero)
                    return null;
                try
                {
                    if (!ImpersonateLoggedOnUser(dup)) return null;
                    try { return CaptureViaDesktop(account); }
                    finally { RevertToSelf(); }
                }
                finally { CloseHandle(dup); }
            }
            finally { CloseHandle(token); }
        }
        catch (Exception ex)
        {
            log.LogDebug(ex, "Screenshot capture skipped");
            return null;
        }
    }

    private static ActivityScreenshotDto? CaptureViaDesktop(string account)
    {
        var sw = GetSystemMetrics(0);
        var sh = GetSystemMetrics(1);
        if (sw < 16 || sh < 16) return null;
        const int maxW = 1280;
        var scale = sw > maxW ? (double)maxW / sw : 1.0;
        var w = Math.Max(1, (int)(sw * scale));
        var h = Math.Max(1, (int)(sh * scale));

        using var full = new Bitmap(sw, sh, PixelFormat.Format24bppRgb);
        using (var g = Graphics.FromImage(full))
            g.CopyFromScreen(0, 0, 0, 0, new Size(sw, sh), CopyPixelOperation.SourceCopy);

        Bitmap shot = full;
        Bitmap? scaled = null;
        if (scale < 1.0)
        {
            scaled = new Bitmap(w, h, PixelFormat.Format24bppRgb);
            using var g = Graphics.FromImage(scaled);
            g.DrawImage(full, 0, 0, w, h);
            shot = scaled;
        }

        try
        {
            using var ms = new MemoryStream();
            var enc = ImageCodecInfo.GetImageEncoders().First(c => c.FormatID == ImageFormat.Jpeg.Guid);
            using var ep = new EncoderParameters(1);
            ep.Param[0] = new EncoderParameter(Encoder.Quality, 55L);
            shot.Save(ms, enc, ep);
            var bytes = ms.ToArray();
            if (bytes.Length is 0 or > 900_000) return null;
            return new ActivityScreenshotDto
            {
                TakenAt = DateTimeOffset.UtcNow.ToString("o"),
                Account = account ?? "",
                Width = shot.Width,
                Height = shot.Height,
                ContentType = "image/jpeg",
                DataBase64 = Convert.ToBase64String(bytes),
            };
        }
        finally
        {
            scaled?.Dispose();
        }
    }

    [DllImport("wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSQueryUserToken(uint sessionId, out IntPtr phToken);
    [DllImport("kernel32.dll")] private static extern uint WTSGetActiveConsoleSessionId();
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool DuplicateTokenEx(IntPtr hExistingToken, uint dwDesiredAccess, IntPtr lpTokenAttributes, int ImpersonationLevel, int TokenType, out IntPtr phNewToken);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool ImpersonateLoggedOnUser(IntPtr hToken);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool RevertToSelf();
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool CloseHandle(IntPtr hObject);
    [DllImport("user32.dll")] private static extern int GetSystemMetrics(int nIndex);
}
