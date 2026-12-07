using System.Drawing;
using System.Drawing.Imaging;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;

namespace ArNet.RemoteHelper;

/// <summary>
/// Runs in the interactive user session (spawned by the agent service).
/// Speaks a simple framed protocol over a named pipe with the service.
/// </summary>
internal static class Program
{
    private const uint Magic = 0x524E5441; // ANTR
    private const byte MsgHello = 1, MsgFrame = 2, MsgInput = 3, MsgQuit = 4, MsgError = 5, MsgState = 6, MsgFrameRect = 7;
    // 1×1 grey JPEG — pipe keepalive when capture fails so the agent does not stall.
    private static readonly byte[] KeepaliveJpeg = Convert.FromBase64String(
        "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAgGBgcGBQgHBwcJCQgKDBQNDAsLDBkSEw8UHRofHh0aHBwgJC4nICIsIxwcKDcpLDAxNDQ0Hyc5PTgyPC4zNDL/2wBDAQkJCQwLDBgNDRgyIRwhMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjL/wAARCAABAAEDASIAAhEBAxEB/8QAFQABAQAAAAAAAAAAAAAAAAAAAAn/xAAUEAEAAAAAAAAAAAAAAAAAAAAA/8QAFQEBAQAAAAAAAAAAAAAAAAAAAAX/xAAUEQEAAAAAAAAAAAAAAAAAAAAA/9oADAMBAAIQAxAAAAGfAP/EABQQAQAAAAAAAAAAAAAAAAAAAAD/2gAIAQEAAQUCf//EABQRAQAAAAAAAAAAAAAAAAAAAAD/2gAIAQMBAT8Bf//EABQRAQAAAAAAAAAAAAAAAAAAAAD/2gAIAQIBAT8Bf//EABQQAQAAAAAAAAAAAAAAAAAAAAD/2gAIAQEABj8Cf//EABQQAQAAAAAAAAAAAAAAAAAAAAD/2gAIAQEAAT8hf//Z");

    private static int Main(string[] args)
    {
        var pipe = "";
        var fps = 4;
        var quality = 55;
        var maxW = 1600;
        for (var i = 0; i < args.Length; i++)
        {
            if (args[i] == "--pipe" && i + 1 < args.Length) pipe = args[++i];
            else if (args[i] == "--fps" && i + 1 < args.Length) int.TryParse(args[++i], out fps);
            else if (args[i] == "--quality" && i + 1 < args.Length) int.TryParse(args[++i], out quality);
            else if (args[i] == "--max-width" && i + 1 < args.Length) int.TryParse(args[++i], out maxW);
        }
        if (string.IsNullOrWhiteSpace(pipe))
        {
            Console.Error.WriteLine("usage: ArNetRemoteHelper --pipe <name>");
            return 2;
        }
        fps = Math.Clamp(fps, 1, 15);
        quality = Math.Clamp(quality, 20, 90);
        maxW = Math.Clamp(maxW, 640, 2560);

        // SetThreadDesktop must run on an STA thread before any GDI/USER objects exist.
        Exception? fail = null;
        var t = new Thread(() =>
        {
            try
            {
                SetProcessDPIAware();
                AttachInputDesktop();
                using var client = new NamedPipeClientStream(".", pipe, PipeDirection.InOut, PipeOptions.Asynchronous);
                client.Connect(15_000);
                Run(client, fps, quality, maxW);
            }
            catch (Exception ex) { fail = ex; }
        });
        t.SetApartmentState(ApartmentState.STA);
        t.IsBackground = false;
        t.Start();
        t.Join();
        if (fail != null)
        {
            Console.Error.WriteLine(fail);
            return 1;
        }
        return 0;
    }

    private static void Run(PipeStream pipe, int fps, int quality, int maxW)
    {
        RefreshScreenMetrics(out var left, out var top, out var width, out var height);
        WriteMsg(pipe, MsgHello, Encoding.UTF8.GetBytes($"{{\"width\":{Math.Max(width, 0)},\"height\":{Math.Max(height, 0)}}}"));

        var encoder = ImageCodecInfo.GetImageEncoders().First(c => c.FormatID == ImageFormat.Jpeg.Guid);
        using var encParams = new EncoderParameters(1);
        encParams.Param[0] = new EncoderParameter(System.Drawing.Imaging.Encoder.Quality, (long)quality);
        var interval = TimeSpan.FromMilliseconds(1000.0 / fps);
        using var cts = new CancellationTokenSource();
        var screenW = width;
        var screenH = height;
        var screenSize = new int[] { width, height }; // [0]=w [1]=h shared with input thread
        var inputQ = new System.Collections.Concurrent.ConcurrentQueue<byte[]>();

        var reader = Task.Run(() =>
        {
            try
            {
                while (!cts.IsCancellationRequested && pipe.IsConnected)
                {
                    var (type, payload) = ReadMsg(pipe);
                    if (type == MsgQuit) { cts.Cancel(); break; }
                    if (type == MsgInput) inputQ.Enqueue(payload);
                }
            }
            catch { cts.Cancel(); }
        });

        // Dedicated STA input thread — never touches GDI capture, so it can re-bind to the
        // current input desktop after login (Winlogon → Default). Capture thread cannot.
        var inputThread = new Thread(() =>
        {
            IntPtr bound = IntPtr.Zero;
            try
            {
                while (!cts.IsCancellationRequested)
                {
                    if (!inputQ.TryDequeue(out var payload))
                    {
                        Thread.Sleep(5);
                        continue;
                    }
                    // Re-attach every event so post-login desktop switches are picked up.
                    bound = RebindInputDesktop(bound);
                    ApplyInput(payload, screenSize[0], screenSize[1]);
                }
            }
            finally
            {
                if (bound != IntPtr.Zero) CloseDesktop(bound);
            }
        });
        inputThread.SetApartmentState(ApartmentState.STA);
        inputThread.IsBackground = true;
        inputThread.Start();

        byte[]? lastGoodJpeg = null;
        var lastSentAt = DateTime.UtcNow;
        var lastStateAt = DateTime.MinValue;
        var blackStreak = 0;
        var quietStreak = 0;
        var curFps = fps;
        var curQuality = quality;
        Bitmap? prevFrame = null;
        var keyframeEvery = TimeSpan.FromSeconds(3);
        var lastKeyframeAt = DateTime.MinValue;
        try
        {
            while (!cts.IsCancellationRequested && pipe.IsConnected)
            {
                RefreshScreenMetrics(out left, out top, out width, out height);
                screenW = width;
                screenH = height;
                screenSize[0] = width;
                screenSize[1] = height;
                Bitmap? frame = null;
                try
                {
                    frame = Capture(left, top, width, height, maxW, out var w, out var h);
                    // Login/lock UI lives on Winlogon; SetThreadDesktop fails after GDI on this
                    // thread, so black frames are retried on a fresh STA desktop thread.
                    var secure = false;
                    if (frame == null || IsMostlyBlack(frame))
                    {
                        blackStreak++;
                        secure = true;
                        frame?.Dispose();
                        frame = null;
                        // Cap expensive desktop rebind — long Join hung the pipe and froze the panel.
                        if (blackStreak <= 2 || blackStreak % 4 == 0)
                        {
                            frame = CaptureOnFreshDesktop(null, maxW, out w, out h)
                                    ?? CaptureOnFreshDesktop("Winlogon", maxW, out w, out h)
                                    ?? CaptureOnFreshDesktop("Default", maxW, out w, out h);
                        }
                    }
                    else blackStreak = 0;

                    var desktopName = QueryInputDesktopName();
                    secure = secure || desktopName.Contains("Winlogon", StringComparison.OrdinalIgnoreCase);
                    var phase = secure ? "switching" : "streaming";
                    if ((DateTime.UtcNow - lastStateAt).TotalMilliseconds > 700)
                    {
                        WriteState(pipe, desktopName, secure, phase, frame != null && !IsMostlyBlack(frame), w, h);
                        lastStateAt = DateTime.UtcNow;
                    }

                    // Adaptive FPS/quality (VNC-like idle backoff).
                    var changed = frame != null && FrameChanged(prevFrame, frame);
                    if (changed) quietStreak = 0;
                    else quietStreak++;
                    if (quietStreak > 8)
                    {
                        curFps = Math.Max(2, fps / 2);
                        curQuality = Math.Max(35, quality - 15);
                    }
                    else if (changed)
                    {
                        curFps = Math.Min(15, fps + 2);
                        curQuality = quality;
                    }
                    encParams.Param[0] = new EncoderParameter(System.Drawing.Imaging.Encoder.Quality, (long)curQuality);
                    interval = TimeSpan.FromMilliseconds(1000.0 / Math.Clamp(curFps, 1, 15));

                    // Full JPEG keyframes only — dirty-rect caused visual glitches through HTTP poll.
                    byte[]? jpeg = null;
                    if (frame != null)
                    {
                        using var ms = new MemoryStream();
                        frame.Save(ms, encoder, encParams);
                        var encoded = ms.ToArray();
                        if (encoded.Length > 100 && encoded[0] == 0xFF && encoded[1] == 0xD8)
                        {
                            jpeg = encoded;
                            if (!IsMostlyBlack(frame))
                                lastGoodJpeg = encoded;
                            WriteMsg(pipe, MsgFrame, encoded);
                            lastSentAt = DateTime.UtcNow;
                            lastKeyframeAt = DateTime.UtcNow;
                        }
                        _ = w; _ = h;
                        prevFrame?.Dispose();
                        prevFrame = (Bitmap)frame.Clone();
                    }

                    // Always keep the pipe alive — silence freezes the agent ReadFrame forever.
                    if (jpeg == null)
                    {
                        jpeg = lastGoodJpeg;
                        if (jpeg != null)
                        {
                            WriteMsg(pipe, MsgFrame, jpeg);
                            lastSentAt = DateTime.UtcNow;
                        }
                        else if ((DateTime.UtcNow - lastSentAt).TotalSeconds > 2)
                        {
                            WriteMsg(pipe, MsgFrame, KeepaliveJpeg);
                            lastSentAt = DateTime.UtcNow;
                        }
                    }
                }
                catch
                {
                    // Invalid handle / desktop switch races — retry next tick.
                    if (lastGoodJpeg != null && (DateTime.UtcNow - lastSentAt).TotalSeconds > 2)
                    {
                        try { WriteMsg(pipe, MsgFrame, lastGoodJpeg); lastSentAt = DateTime.UtcNow; } catch { /* ignore */ }
                    }
                }
                finally
                {
                    frame?.Dispose();
                }
                Thread.Sleep(interval);
            }
        }
        finally
        {
            prevFrame?.Dispose();
            try { WriteMsg(pipe, MsgQuit, Array.Empty<byte>()); } catch { /* ignore */ }
            cts.Cancel();
            try { inputThread.Join(1500); } catch { /* ignore */ }
            try { reader.Wait(2000); } catch { /* ignore */ }
        }
    }

    private static void WriteState(PipeStream pipe, string desktop, bool secure, string phase, bool captureOk, int w, int h)
    {
        var json = $"{{\"desktop\":{JsonEscape(desktop)},\"secure_desktop\":{(secure ? "true" : "false")},\"phase\":{JsonEscape(phase)},\"capture_ok\":{(captureOk ? "true" : "false")},\"width\":{w},\"height\":{h}}}";
        WriteMsg(pipe, MsgState, Encoding.UTF8.GetBytes(json));
    }

    private static string JsonEscape(string s)
        => "\"" + s.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("\"", "\\\"", StringComparison.Ordinal) + "\"";

    private static void WriteFrameRect(PipeStream pipe, int x, int y, int w, int h, byte[] jpeg)
    {
        var payload = new byte[16 + jpeg.Length];
        BitConverter.TryWriteBytes(payload.AsSpan(0, 4), x);
        BitConverter.TryWriteBytes(payload.AsSpan(4, 4), y);
        BitConverter.TryWriteBytes(payload.AsSpan(8, 4), w);
        BitConverter.TryWriteBytes(payload.AsSpan(12, 4), h);
        Buffer.BlockCopy(jpeg, 0, payload, 16, jpeg.Length);
        WriteMsg(pipe, MsgFrameRect, payload);
    }

    private static string QueryInputDesktopName()
    {
        try
        {
            var h = OpenInputDesktop(0, false, DesktopAccess);
            if (h == IntPtr.Zero) return "";
            try
            {
                var buf = new char[256];
                uint needed = 0;
                if (!GetUserObjectInformation(h, 2, buf, (uint)(buf.Length * 2), ref needed)) // UOI_NAME=2
                    return "";
                var n = Array.IndexOf(buf, '\0');
                return new string(buf, 0, n < 0 ? buf.Length : n);
            }
            finally { CloseDesktop(h); }
        }
        catch { return ""; }
    }

    private static bool FrameChanged(Bitmap? prev, Bitmap cur)
    {
        if (prev == null || prev.Width != cur.Width || prev.Height != cur.Height) return true;
        var stepX = Math.Max(1, cur.Width / 24);
        var stepY = Math.Max(1, cur.Height / 24);
        var diff = 0;
        var n = 0;
        for (var y = 0; y < cur.Height; y += stepY)
        for (var x = 0; x < cur.Width; x += stepX)
        {
            var a = prev.GetPixel(x, y);
            var b = cur.GetPixel(x, y);
            diff += Math.Abs(a.R - b.R) + Math.Abs(a.G - b.G) + Math.Abs(a.B - b.B);
            n++;
        }
        return n > 0 && diff / (double)n > 18.0;
    }

    private static bool TryEncodeDirtyRect(Bitmap prev, Bitmap cur, ImageCodecInfo encoder, EncoderParameters encParams,
        out int rx, out int ry, out int rw, out int rh, out byte[]? jpeg)
    {
        rx = ry = rw = rh = 0;
        jpeg = null;
        if (prev.Width != cur.Width || prev.Height != cur.Height) return false;
        var minX = cur.Width; var minY = cur.Height; var maxX = -1; var maxY = -1;
        var step = Math.Max(4, Math.Min(cur.Width, cur.Height) / 64);
        for (var y = 0; y < cur.Height; y += step)
        for (var x = 0; x < cur.Width; x += step)
        {
            var a = prev.GetPixel(x, y);
            var b = cur.GetPixel(x, y);
            if (Math.Abs(a.R - b.R) + Math.Abs(a.G - b.G) + Math.Abs(a.B - b.B) > 24)
            {
                if (x < minX) minX = x;
                if (y < minY) minY = y;
                if (x > maxX) maxX = x;
                if (y > maxY) maxY = y;
            }
        }
        if (maxX < 0) return false;
        minX = Math.Max(0, minX - step);
        minY = Math.Max(0, minY - step);
        maxX = Math.Min(cur.Width - 1, maxX + step);
        maxY = Math.Min(cur.Height - 1, maxY + step);
        rw = maxX - minX + 1;
        rh = maxY - minY + 1;
        // Skip tiny savings — full frame is cheaper/clearer.
        if (rw * rh > cur.Width * cur.Height * 0.55) return false;
        if (rw < 16 || rh < 16) return false;
        rx = minX; ry = minY;
        using var tile = cur.Clone(new Rectangle(rx, ry, rw, rh), cur.PixelFormat);
        using var ms = new MemoryStream();
        tile.Save(ms, encoder, encParams);
        var encoded = ms.ToArray();
        if (encoded.Length < 100) return false;
        jpeg = encoded;
        return true;
    }

    /// <summary>Bind this (input) thread to the interactive input desktop; returns new handle.</summary>
    private static IntPtr RebindInputDesktop(IntPtr previous)
    {
        try
        {
            var h = OpenInputDesktop(0, false, DesktopAccess);
            if (h == IntPtr.Zero)
                h = OpenDesktop("Default", 0, false, DesktopAccess);
            if (h == IntPtr.Zero)
                h = OpenDesktop("Winlogon", 0, false, DesktopAccess);
            if (h == IntPtr.Zero) return previous;
            if (!SetThreadDesktop(h))
            {
                CloseDesktop(h);
                return previous;
            }
            if (previous != IntPtr.Zero && previous != h)
                CloseDesktop(previous);
            return h;
        }
        catch { return previous; }
    }

    private static void RefreshScreenMetrics(out int left, out int top, out int width, out int height)
    {
        left = GetSystemMetrics(76);  // SM_XVIRTUALSCREEN
        top = GetSystemMetrics(77);   // SM_YVIRTUALSCREEN
        width = GetSystemMetrics(78); // SM_CXVIRTUALSCREEN
        height = GetSystemMetrics(79);// SM_CYVIRTUALSCREEN
        if (width >= 16 && height >= 16) return;
        left = 0;
        top = 0;
        width = GetSystemMetrics(0);
        height = GetSystemMetrics(1);
    }

    private static IntPtr _inputDesktop;
    private const uint DesktopAccess = 0x10000000 | 0x0001 | 0x0080 | 0x0100;

    /// <summary>
    /// Switch this thread onto the interactive input desktop (needed after CreateProcessAsUser).
    /// At the login/lock screen the input desktop is Winlogon; after sign-in it becomes Default.
    /// </summary>
    private static void AttachInputDesktop()
    {
        try
        {
            var h = OpenInputDesktop(0, false, DesktopAccess);
            if (h == IntPtr.Zero)
                h = OpenDesktop("Winlogon", 0, false, DesktopAccess);
            if (h == IntPtr.Zero)
                h = OpenDesktop("Default", 0, false, DesktopAccess);
            if (h == IntPtr.Zero) return;
            if (!SetThreadDesktop(h))
            {
                CloseDesktop(h);
                return;
            }
            if (_inputDesktop != IntPtr.Zero && _inputDesktop != h)
                CloseDesktop(_inputDesktop);
            _inputDesktop = h;
        }
        catch { /* best-effort */ }
    }

    /// <summary>
    /// Capture from a brand-new STA thread bound to the given desktop (or current input desktop).
    /// Required for login-screen switches: SetThreadDesktop cannot run after GDI on the main thread.
    /// </summary>
    private static Bitmap? CaptureOnFreshDesktop(string? desktopName, int maxW, out int outW, out int outH)
    {
        outW = 0; outH = 0;
        Bitmap? result = null;
        var ow = 0;
        var oh = 0;
        Exception? fail = null;
        var t = new Thread(() =>
        {
            try
            {
                IntPtr h = IntPtr.Zero;
                if (!string.IsNullOrEmpty(desktopName))
                    h = OpenDesktop(desktopName, 0, false, DesktopAccess);
                if (h == IntPtr.Zero)
                    h = OpenInputDesktop(0, false, DesktopAccess);
                if (h == IntPtr.Zero)
                    return;
                try
                {
                    if (!SetThreadDesktop(h))
                        return;
                    RefreshScreenMetrics(out var left, out var top, out var width, out var height);
                    result = Capture(left, top, width, height, maxW, out ow, out oh);
                }
                finally
                {
                    CloseDesktop(h);
                }
            }
            catch (Exception ex) { fail = ex; }
        });
        t.SetApartmentState(ApartmentState.STA);
        t.IsBackground = true;
        t.Start();
        if (!t.Join(1200))
            return null;
        _ = fail;
        outW = ow; outH = oh;
        return result;
    }

    private static Bitmap? Capture(int left, int top, int width, int height, int maxW, out int outW, out int outH)
    {
        outW = width; outH = height;
        if (width < 16 || height < 16) return null;

        Bitmap? bmp = CaptureBitBlt(left, top, width, height)
                      ?? CaptureWindowDc(left, top, width, height)
                      ?? CapturePrintWindow(GetDesktopWindow(), width, height)
                      ?? CaptureCopyFromScreen(left, top, width, height);

        if (bmp != null && IsMostlyBlack(bmp))
        {
            // RDP/DWM often yields a black desktop DC — composite visible top-level windows.
            var composite = CaptureWindowsComposite(left, top, width, height);
            if (composite != null && !IsMostlyBlack(composite))
            {
                bmp.Dispose();
                bmp = composite;
            }
            else
            {
                composite?.Dispose();
                var pw = GetSystemMetrics(0);
                var ph = GetSystemMetrics(1);
                var shell = GetShellWindow();
                var alt = (shell != IntPtr.Zero ? CapturePrintWindow(shell, pw, ph) : null)
                          ?? CapturePrintWindow(GetDesktopWindow(), pw, ph);
                if (alt != null && !IsMostlyBlack(alt))
                {
                    bmp.Dispose();
                    bmp = alt;
                    width = pw;
                    height = ph;
                    left = 0;
                    top = 0;
                }
                else alt?.Dispose();
            }
        }

        if (bmp == null) return null;

        // BitBlt / PrintWindow / CopyFromScreen omit the hardware cursor.
        // Paint a solid arrow AFTER downscale so it stays JPEG-visible at fixed pixel size.
        float scaleX = 1f, scaleY = 1f;
        if (width > maxW)
        {
            var nh = Math.Max(1, height * maxW / width);
            scaleX = maxW / (float)width;
            scaleY = nh / (float)height;
            var scaled = new Bitmap(bmp, maxW, nh);
            bmp.Dispose();
            bmp = scaled;
            outW = maxW; outH = nh;
        }
        else
        {
            outW = width; outH = height;
        }
        DrawCursorOverlay(bmp, left, top, scaleX, scaleY);
        return bmp;
    }

    /// <summary>
    /// GDI capture never includes the OS pointer. Always paint a solid high-contrast
    /// arrow at the scaled cursor position — do not rely on DrawIconEx/alpha layers
    /// (those were invisible on many 24bpp JPEG frames in 0.12.3).
    /// </summary>
    private static void DrawCursorOverlay(Bitmap bmp, int left, int top, float scaleX, float scaleY)
    {
        try
        {
            var tipX = bmp.Width / 2;
            var tipY = bmp.Height / 2;
            var ci = new CURSORINFO { cbSize = Marshal.SizeOf<CURSORINFO>() };
            if (GetCursorInfo(ref ci))
            {
                tipX = (int)Math.Round((ci.ptScreenPos.X - left) * scaleX);
                tipY = (int)Math.Round((ci.ptScreenPos.Y - top) * scaleY);
            }
            // Outside the frame (multi-monitor edge) — still skip.
            if (tipX < -8 || tipY < -8 || tipX >= bmp.Width + 8 || tipY >= bmp.Height + 8) return;

            using var g = Graphics.FromImage(bmp);
            g.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.None;
            DrawSolidArrow(g, tipX, tipY);
        }
        catch { /* cursor overlay is best-effort */ }
    }

    /// <summary>Opaque white arrow + thick black outline — survives JPEG q=35 and downscale.</summary>
    private static void DrawSolidArrow(Graphics g, int tipX, int tipY)
    {
        Point[] outline =
        {
            new(tipX, tipY),
            new(tipX, tipY + 22),
            new(tipX + 5, tipY + 17),
            new(tipX + 10, tipY + 28),
            new(tipX + 14, tipY + 26),
            new(tipX + 9, tipY + 15),
            new(tipX + 17, tipY + 15),
        };
        using var fill = new SolidBrush(Color.White);
        using var stroke = new Pen(Color.Black, 2f);
        g.FillPolygon(fill, outline);
        g.DrawPolygon(stroke, outline);
        // Tip pixel — easy to detect in dumps / proves overlay ran.
        g.FillRectangle(Brushes.Red, tipX, tipY, 2, 2);
    }

    private static Bitmap? CaptureBitBlt(int left, int top, int width, int height)
    {
        var hdcScreen = GetDC(IntPtr.Zero);
        if (hdcScreen == IntPtr.Zero) return null;
        try
        {
            var bmp = new Bitmap(width, height, PixelFormat.Format24bppRgb);
            using var g = Graphics.FromImage(bmp);
            g.CompositingMode = System.Drawing.Drawing2D.CompositingMode.SourceCopy;
            var hdcDest = g.GetHdc();
            try
            {
                // SRCCOPY | CAPTUREBLT
                if (!BitBlt(hdcDest, 0, 0, width, height, hdcScreen, left, top, unchecked((int)0x40CC0020)))
                {
                    bmp.Dispose();
                    return null;
                }
            }
            finally { g.ReleaseHdc(hdcDest); }
            return bmp;
        }
        finally { ReleaseDC(IntPtr.Zero, hdcScreen); }
    }

    private static Bitmap? CaptureWindowDc(int left, int top, int width, int height)
    {
        var hwnd = GetDesktopWindow();
        var hdcScreen = GetWindowDC(hwnd);
        if (hdcScreen == IntPtr.Zero) return null;
        try
        {
            var bmp = new Bitmap(width, height, PixelFormat.Format24bppRgb);
            using var g = Graphics.FromImage(bmp);
            var hdcDest = g.GetHdc();
            try
            {
                if (!BitBlt(hdcDest, 0, 0, width, height, hdcScreen, left, top, unchecked((int)0x40CC0020)))
                {
                    bmp.Dispose();
                    return null;
                }
            }
            finally { g.ReleaseHdc(hdcDest); }
            return bmp;
        }
        finally { ReleaseDC(hwnd, hdcScreen); }
    }

    private static Bitmap? CapturePrintWindow(IntPtr hwnd, int width, int height)
    {
        if (hwnd == IntPtr.Zero || width < 16 || height < 16) return null;
        var bmp = new Bitmap(width, height, PixelFormat.Format24bppRgb);
        using var g = Graphics.FromImage(bmp);
        g.Clear(Color.Black);
        var hdc = g.GetHdc();
        try
        {
            if (!PrintWindow(hwnd, hdc, 2) && !PrintWindow(hwnd, hdc, 0))
            {
                bmp.Dispose();
                return null;
            }
        }
        finally { g.ReleaseHdc(hdc); }
        return bmp;
    }

    private static Bitmap? CaptureCopyFromScreen(int left, int top, int width, int height)
    {
        try
        {
            var bmp = new Bitmap(width, height, PixelFormat.Format24bppRgb);
            using var g = Graphics.FromImage(bmp);
            g.CopyFromScreen(left, top, 0, 0, new Size(width, height),
                CopyPixelOperation.SourceCopy | (CopyPixelOperation)0x40000000);
            return bmp;
        }
        catch { return null; }
    }

    private static Bitmap? CaptureWindowsComposite(int left, int top, int width, int height)
    {
        var bmp = new Bitmap(width, height, PixelFormat.Format24bppRgb);
        using var g = Graphics.FromImage(bmp);
        g.Clear(Color.Black);
        var pieces = new List<(Rectangle rect, Bitmap tile)>();
        try
        {
            var deadline = Environment.TickCount64 + 400;
            EnumWindows((hwnd, _) =>
            {
                try
                {
                    if (Environment.TickCount64 > deadline || pieces.Count >= 12) return false;
                    if (!IsWindowVisible(hwnd) || IsIconic(hwnd)) return true;
                    if (!GetWindowRect(hwnd, out var rc)) return true;
                    var w = rc.Right - rc.Left;
                    var h = rc.Bottom - rc.Top;
                    if (w < 8 || h < 8 || w > 8192 || h > 8192) return true;
                    var tile = new Bitmap(w, h, PixelFormat.Format24bppRgb);
                    using (var gt = Graphics.FromImage(tile))
                    {
                        gt.Clear(Color.Black);
                        var hdc = gt.GetHdc();
                        try
                        {
                            if (!PrintWindow(hwnd, hdc, 2))
                                PrintWindow(hwnd, hdc, 0);
                        }
                        finally { gt.ReleaseHdc(hdc); }
                    }
                    if (IsMostlyBlack(tile))
                    {
                        tile.Dispose();
                        return true;
                    }
                    pieces.Add((new Rectangle(rc.Left - left, rc.Top - top, w, h), tile));
                }
                catch { /* skip window */ }
                return true;
            }, IntPtr.Zero);

            // Draw back-to-front (EnumWindows is typically Z-order top-first — reverse).
            for (var i = pieces.Count - 1; i >= 0; i--)
            {
                var (rect, tile) = pieces[i];
                g.DrawImage(tile, rect);
            }
        }
        finally
        {
            foreach (var (_, tile) in pieces) tile.Dispose();
        }

        return IsMostlyBlack(bmp) ? null : bmp;
    }

    // Detects a failed capture (BitBlt on the wrong desktop yields pure 0,0,0), not a dark
    // wallpaper or dark theme: any visibly lit sample means the frame is real.
    private static bool IsMostlyBlack(Bitmap bmp)
    {
        var lit = 0;
        for (var y = 0; y < bmp.Height; y += Math.Max(1, bmp.Height / 32))
        for (var x = 0; x < bmp.Width; x += Math.Max(1, bmp.Width / 32))
        {
            var c = bmp.GetPixel(x, y);
            if ((c.R > 3 || c.G > 3 || c.B > 3) && ++lit >= 3) return false;
        }
        return true;
    }

    private static void ApplyInput(byte[] payload, int screenW, int screenH)
    {
        try
        {
            using var doc = JsonDocument.Parse(payload);
            var root = doc.RootElement;
            var type = root.TryGetProperty("type", out var t) ? t.GetString() ?? "" : "";
            var x = root.TryGetProperty("x", out var xv) ? xv.GetDouble() : 0;
            var y = root.TryGetProperty("y", out var yv) ? yv.GetDouble() : 0;
            var button = root.TryGetProperty("button", out var b) ? b.GetInt32() : 0;
            var delta = root.TryGetProperty("delta_y", out var d) ? d.GetDouble() : 0;
            var code = root.TryGetProperty("code", out var c) ? c.GetString() : root.TryGetProperty("key", out var k) ? k.GetString() : null;

            // Map normalized coords onto the captured virtual screen (same metrics as BitBlt).
            RefreshScreenMetrics(out var left, out var top, out var width, out var height);
            if (width < 2) width = Math.Max(screenW, 2);
            if (height < 2) height = Math.Max(screenH, 2);
            var px = left + (int)Math.Clamp(Math.Round(x * (width - 1)), 0, width - 1);
            var py = top + (int)Math.Clamp(Math.Round(y * (height - 1)), 0, height - 1);

            switch (type)
            {
                case "mouse_move":
                    SetCursorPos(px, py);
                    break;
                case "mouse_down":
                    SetCursorPos(px, py);
                    MouseButton(button, down: true);
                    break;
                case "mouse_up":
                    SetCursorPos(px, py);
                    MouseButton(button, down: false);
                    break;
                case "mouse_wheel":
                    // wheel delta from browser is already pixel-ish; Windows expects multiples of 120.
                    var wheel = (int)Math.Clamp(delta, -2400, 2400);
                    if (wheel == 0) wheel = delta < 0 ? -120 : 120;
                    SendMouseInput(0, 0, unchecked((uint)wheel), 0x0800);
                    break;
                case "key_down":
                    SendKey(code, true);
                    break;
                case "key_up":
                    SendKey(code, false);
                    break;
            }
        }
        catch { /* ignore bad events */ }
    }

    private static void MouseButton(int button, bool down)
    {
        var flags = (button, down) switch
        {
            (2, true) => 0x0008u,  // RIGHTDOWN
            (2, false) => 0x0010u, // RIGHTUP
            (1, true) => 0x0020u,  // MIDDLEDOWN
            (1, false) => 0x0040u, // MIDDLEUP
            (_, true) => 0x0002u,  // LEFTDOWN
            _ => 0x0004u,          // LEFTUP
        };
        SendMouseInput(0, 0, 0, flags);
    }

    private static void SendMouseInput(int dx, int dy, uint data, uint flags)
    {
        var input = NewMouseInput(dx, dy, data, flags);
        if (SendInput(1, new[] { input }, INPUT.Size) == 0)
            mouse_event(flags, (uint)dx, (uint)dy, data, UIntPtr.Zero);
    }

    private static void SendKey(string? code, bool down)
    {
        var vk = MapKey(code);
        if (vk == 0) return;
        var input = NewKeyInput(vk, down);
        if (SendInput(1, new[] { input }, INPUT.Size) == 0)
            keybd_event((byte)vk, 0, down ? 0u : 2u, UIntPtr.Zero);
    }

    private static INPUT NewMouseInput(int dx, int dy, uint data, uint flags) => new()
    {
        type = 0,
        U = new InputUnion { mi = new MOUSEINPUT { dx = dx, dy = dy, mouseData = data, dwFlags = flags } },
    };

    private static INPUT NewKeyInput(ushort vk, bool down) => new()
    {
        type = 1,
        U = new InputUnion { ki = new KEYBDINPUT { wVk = vk, dwFlags = down ? 0u : 0x0002u } },
    };
    private static ushort MapKey(string? code) => code switch
    {
        "Enter" or "NumpadEnter" => 0x0D,
        "Escape" => 0x1B,
        "Backspace" => 0x08,
        "Tab" => 0x09,
        "Space" => 0x20,
        "Delete" => 0x2E,
        "ArrowLeft" => 0x25,
        "ArrowUp" => 0x26,
        "ArrowRight" => 0x27,
        "ArrowDown" => 0x28,
        "ControlLeft" or "ControlRight" => 0x11,
        "ShiftLeft" or "ShiftRight" => 0x10,
        "AltLeft" or "AltRight" => 0x12,
        _ when !string.IsNullOrEmpty(code) && code.Length == 1 => (ushort)char.ToUpperInvariant(code[0]),
        _ when code is { Length: 4 } && code.StartsWith("Key") => (ushort)char.ToUpperInvariant(code[3]),
        _ when code is { Length: 6 } && code.StartsWith("Digit") => (ushort)code[5],
        _ => 0,
    };

    private static void WriteMsg(Stream s, byte type, byte[] payload)
    {
        Span<byte> hdr = stackalloc byte[9];
        BitConverter.TryWriteBytes(hdr[..4], Magic);
        hdr[4] = type;
        BitConverter.TryWriteBytes(hdr[5..], payload.Length);
        s.Write(hdr);
        if (payload.Length > 0) s.Write(payload);
        s.Flush();
    }

    private static (byte type, byte[] payload) ReadMsg(Stream s)
    {
        Span<byte> hdr = stackalloc byte[9];
        ReadExact(s, hdr);
        var magic = BitConverter.ToUInt32(hdr);
        if (magic != Magic) throw new InvalidDataException("bad magic");
        var type = hdr[4];
        var len = BitConverter.ToInt32(hdr[5..]);
        if (len < 0 || len > 4_000_000) throw new InvalidDataException("bad len");
        var payload = len == 0 ? Array.Empty<byte>() : new byte[len];
        if (len > 0) ReadExact(s, payload);
        return (type, payload);
    }

    private static void ReadExact(Stream s, Span<byte> buf)
    {
        var o = 0;
        while (o < buf.Length)
        {
            var n = s.Read(buf[o..]);
            if (n <= 0) throw new EndOfStreamException();
            o += n;
        }
    }

    private delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

    [DllImport("user32.dll")] private static extern bool SetProcessDPIAware();
    [DllImport("user32.dll")] private static extern int GetSystemMetrics(int nIndex);
    [DllImport("user32.dll", SetLastError = true)] private static extern IntPtr OpenInputDesktop(uint dwFlags, bool fInherit, uint dwDesiredAccess);
    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr OpenDesktop(string lpszDesktop, uint dwFlags, bool fInherit, uint dwDesiredAccess);
    [DllImport("user32.dll", SetLastError = true)] private static extern bool SetThreadDesktop(IntPtr hDesktop);
    [DllImport("user32.dll", SetLastError = true)] private static extern bool CloseDesktop(IntPtr hDesktop);
    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool GetUserObjectInformation(IntPtr hObj, int nIndex, char[] pvInfo, uint nLength, ref uint lpnLengthNeeded);
    [DllImport("user32.dll")] private static extern IntPtr GetDC(IntPtr hWnd);
    [DllImport("user32.dll")] private static extern IntPtr GetWindowDC(IntPtr hWnd);
    [DllImport("user32.dll")] private static extern int ReleaseDC(IntPtr hWnd, IntPtr hDC);
    [DllImport("user32.dll")] private static extern IntPtr GetDesktopWindow();
    [DllImport("user32.dll")] private static extern IntPtr GetShellWindow();
    [DllImport("user32.dll")] private static extern bool IsWindowVisible(IntPtr hWnd);
    [DllImport("user32.dll")] private static extern bool IsIconic(IntPtr hWnd);
    [DllImport("user32.dll")] private static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);
    [DllImport("user32.dll", SetLastError = true)] private static extern bool GetWindowRect(IntPtr hWnd, out RECT lpRect);
    [DllImport("user32.dll", EntryPoint = "GetWindowLongW")] private static extern int GetWindowLong(IntPtr hWnd, int nIndex);
    [DllImport("user32.dll", SetLastError = true)] private static extern bool PrintWindow(IntPtr hwnd, IntPtr hdcBlt, uint nFlags);
    [DllImport("gdi32.dll", SetLastError = true)] private static extern bool BitBlt(IntPtr hdcDest, int x, int y, int cx, int cy, IntPtr hdcSrc, int x1, int y1, int rop);
    [DllImport("user32.dll", SetLastError = true)] private static extern uint SendInput(uint nInputs, INPUT[] pInputs, int cbSize);
    [DllImport("user32.dll")] private static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] private static extern void mouse_event(uint dwFlags, uint dx, uint dy, uint dwData, UIntPtr dwExtraInfo);
    [DllImport("user32.dll")] private static extern void keybd_event(byte bVk, byte bScan, uint dwFlags, UIntPtr dwExtraInfo);
    [DllImport("user32.dll")] private static extern bool GetCursorInfo(ref CURSORINFO pci);
    [DllImport("user32.dll")] private static extern bool GetIconInfo(IntPtr hIcon, out ICONINFO piconinfo);
    [DllImport("user32.dll")] private static extern bool DrawIconEx(IntPtr hdc, int xLeft, int yTop, IntPtr hIcon, int cxWidth, int cyWidth, uint istepIfAniCur, IntPtr hbrFlickerFreeDraw, uint diFlags);
    [DllImport("user32.dll")] private static extern bool DrawIcon(IntPtr hDC, int X, int Y, IntPtr hIcon);
    [DllImport("user32.dll")] private static extern IntPtr LoadCursor(IntPtr hInstance, int lpCursorName);
    [DllImport("gdi32.dll")] private static extern bool DeleteObject(IntPtr hObject);

    private const int IDC_ARROW = 32512;
    private const uint DI_NORMAL = 0x0003;
    private const uint DI_DEFAULTSIZE = 0x0008;

    [StructLayout(LayoutKind.Sequential)] private struct POINT { public int X, Y; }
    [StructLayout(LayoutKind.Sequential)]
    private struct CURSORINFO
    {
        public int cbSize;
        public int flags;
        public IntPtr hCursor;
        public POINT ptScreenPos;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct ICONINFO
    {
        public int fIcon; // BOOL (4 bytes) — C# bool is 1 byte and misaligns hotspots
        public uint xHotspot;
        public uint yHotspot;
        public IntPtr hbmMask;
        public IntPtr hbmColor;
    }

    [StructLayout(LayoutKind.Sequential)] private struct RECT { public int Left, Top, Right, Bottom; }

    /// <summary>x64-correct INPUT size (type + padding + 32-byte union).</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct INPUT
    {
        public uint type;
        public InputUnion U;
        public static int Size => Marshal.SizeOf<INPUT>();
    }

    [StructLayout(LayoutKind.Explicit)]
    private struct InputUnion
    {
        [FieldOffset(0)] public MOUSEINPUT mi;
        [FieldOffset(0)] public KEYBDINPUT ki;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MOUSEINPUT
    {
        public int dx;
        public int dy;
        public uint mouseData;
        public uint dwFlags;
        public uint time;
        public UIntPtr dwExtraInfo;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct KEYBDINPUT
    {
        public ushort wVk;
        public ushort wScan;
        public uint dwFlags;
        public uint time;
        public UIntPtr dwExtraInfo;
    }
}
