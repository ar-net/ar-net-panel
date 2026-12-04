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
    private const byte MsgHello = 1, MsgFrame = 2, MsgInput = 3, MsgQuit = 4, MsgError = 5;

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
        fps = Math.Clamp(fps, 1, 10);
        quality = Math.Clamp(quality, 20, 90);
        maxW = Math.Clamp(maxW, 640, 2560);

        try
        {
            AttachInputDesktop();
            // Agent service owns the pipe (SYSTEM); helper connects as client from the interactive session.
            using var client = new NamedPipeClientStream(".", pipe, PipeDirection.InOut, PipeOptions.Asynchronous);
            client.Connect(15_000);
            Run(client, fps, quality, maxW);
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine(ex);
            return 1;
        }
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

        var reader = Task.Run(() =>
        {
            try
            {
                while (!cts.IsCancellationRequested && pipe.IsConnected)
                {
                    var (type, payload) = ReadMsg(pipe);
                    if (type == MsgQuit) { cts.Cancel(); break; }
                    if (type == MsgInput)
                    {
                        AttachInputDesktop();
                        ApplyInput(payload, screenW, screenH);
                    }
                }
            }
            catch { cts.Cancel(); }
        });

        try
        {
            while (!cts.IsCancellationRequested && pipe.IsConnected)
            {
                // Login / lock screen switches WinSta desktops; re-attach every tick.
                AttachInputDesktop();
                RefreshScreenMetrics(out left, out top, out width, out height);
                screenW = width;
                screenH = height;
                Bitmap? frame = null;
                try
                {
                    frame = Capture(left, top, width, height, maxW, out var w, out var h);
                    if (frame != null)
                    {
                        using var ms = new MemoryStream();
                        frame.Save(ms, encoder, encParams);
                        var jpeg = ms.ToArray();
                        // Guard against corrupt payloads (browser shows alt text on black stage).
                        if (jpeg.Length > 100 && jpeg[0] == 0xFF && jpeg[1] == 0xD8)
                            WriteMsg(pipe, MsgFrame, jpeg);
                        _ = w; _ = h;
                    }
                    // Locked/secure desktop: keep retrying until the panel sends MsgQuit.
                }
                catch (Exception)
                {
                    // Invalid handle / desktop switch races — retry next tick.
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
            try { WriteMsg(pipe, MsgQuit, Array.Empty<byte>()); } catch { /* ignore */ }
            cts.Cancel();
            try { reader.Wait(2000); } catch { /* ignore */ }
        }
    }

    private static void RefreshScreenMetrics(out int left, out int top, out int width, out int height)
    {
        left = GetSystemMetrics(76);
        top = GetSystemMetrics(77);
        width = GetSystemMetrics(78);
        height = GetSystemMetrics(79);
        if (width >= 16 && height >= 16) return;
        // Fallback to primary monitor when virtual-screen metrics are unavailable.
        left = 0;
        top = 0;
        width = GetSystemMetrics(0);
        height = GetSystemMetrics(1);
    }

    private static IntPtr _inputDesktop;

    /// <summary>
    /// Switch this thread onto the interactive input desktop (needed after CreateProcessAsUser).
    /// At the login/lock screen the input desktop is Winlogon; after sign-in it becomes Default.
    /// </summary>
    private static void AttachInputDesktop()
    {
        try
        {
            // DESKTOP_GENERIC_ALL — read/write/switch
            const uint access = 0x10000000 | 0x0001 | 0x0080 | 0x0100;
            var h = OpenInputDesktop(0, true, access);
            if (h == IntPtr.Zero)
                h = OpenDesktop("Winlogon", 0, true, access);
            if (h == IntPtr.Zero)
                h = OpenDesktop("Default", 0, true, access);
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

    private static Bitmap? Capture(int left, int top, int width, int height, int maxW, out int outW, out int outH)
    {
        outW = width; outH = height;
        if (width < 16 || height < 16) return null;

        // Prefer primary-monitor bounds when virtual-screen blit yields a black frame (common on RDP).
        Bitmap? bmp = CaptureBitBlt(left, top, width, height)
                      ?? CapturePrintWindow(width, height)
                      ?? CaptureCopyFromScreen(left, top, width, height);
        if (bmp == null) return null;

        // If the frame is essentially black, retry primary-monitor + PrintWindow once.
        if (IsMostlyBlack(bmp))
        {
            var pw = GetSystemMetrics(0);
            var ph = GetSystemMetrics(1);
            var alt = CapturePrintWindow(pw, ph) ?? CaptureBitBlt(0, 0, pw, ph);
            if (alt != null && !IsMostlyBlack(alt))
            {
                bmp.Dispose();
                bmp = alt;
                width = pw;
                height = ph;
            }
            else
            {
                alt?.Dispose();
            }
        }

        if (width > maxW)
        {
            var nh = Math.Max(1, height * maxW / width);
            var scaled = new Bitmap(bmp, maxW, nh);
            bmp.Dispose();
            outW = maxW; outH = nh;
            return scaled;
        }
        outW = width; outH = height;
        return bmp;
    }

    private static Bitmap? CaptureBitBlt(int left, int top, int width, int height)
    {
        var hdcScreen = GetDC(IntPtr.Zero);
        if (hdcScreen == IntPtr.Zero) return null;
        try
        {
            var bmp = new Bitmap(width, height, PixelFormat.Format24bppRgb);
            using var g = Graphics.FromImage(bmp);
            var hdcDest = g.GetHdc();
            try
            {
                // SRCCOPY | CAPTUREBLT — include layered windows; plain SRCCOPY is often black under DWM/RDP.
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

    private static Bitmap? CapturePrintWindow(int width, int height)
    {
        var hwnd = GetDesktopWindow();
        if (hwnd == IntPtr.Zero) return null;
        var bmp = new Bitmap(width, height, PixelFormat.Format24bppRgb);
        using var g = Graphics.FromImage(bmp);
        var hdc = g.GetHdc();
        try
        {
            // PW_RENDERFULLCONTENT (0x2) — renders DWM composition instead of a blank buffer.
            if (!PrintWindow(hwnd, hdc, 2))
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

    private static bool IsMostlyBlack(Bitmap bmp)
    {
        // Sample a grid; treat as black if mean luminance is very low.
        long sum = 0;
        var n = 0;
        for (var y = 0; y < bmp.Height; y += Math.Max(1, bmp.Height / 16))
        for (var x = 0; x < bmp.Width; x += Math.Max(1, bmp.Width / 16))
        {
            var c = bmp.GetPixel(x, y);
            sum += c.R + c.G + c.B;
            n++;
        }
        return n > 0 && sum / (double)(n * 3) < 8.0;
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
            var absX = (int)Math.Clamp(x * 65535.0, 0, 65535);
            var absY = (int)Math.Clamp(y * 65535.0, 0, 65535);
            switch (type)
            {
                case "mouse_move": SendMouse(absX, absY, 0x0001 | 0x8000); break;
                case "mouse_down": SendMouse(absX, absY, 0x0001 | 0x8000 | ButtonDown(button)); break;
                case "mouse_up": SendMouse(absX, absY, 0x0001 | 0x8000 | ButtonUp(button)); break;
                case "mouse_wheel": SendWheel((int)delta); break;
                case "key_down": SendKey(code, true); break;
                case "key_up": SendKey(code, false); break;
            }
        }
        catch { /* ignore bad events */ }
        _ = screenW; _ = screenH;
    }

    private static uint ButtonDown(int b) => b switch { 2 => 0x0008u, 1 => 0x0020u, _ => 0x0002u };
    private static uint ButtonUp(int b) => b switch { 2 => 0x0010u, 1 => 0x0040u, _ => 0x0004u };

    private static void SendMouse(int absX, int absY, uint flags)
    {
        var input = new INPUT { type = 0, U = new InputUnion { mi = new MOUSEINPUT { dx = absX, dy = absY, dwFlags = flags } } };
        SendInput(1, new[] { input }, Marshal.SizeOf<INPUT>());
    }
    private static void SendWheel(int delta)
    {
        var input = new INPUT { type = 0, U = new InputUnion { mi = new MOUSEINPUT { mouseData = (uint)delta, dwFlags = 0x0800 } } };
        SendInput(1, new[] { input }, Marshal.SizeOf<INPUT>());
    }
    private static void SendKey(string? code, bool down)
    {
        var vk = MapKey(code);
        if (vk == 0) return;
        var input = new INPUT { type = 1, U = new InputUnion { ki = new KEYBDINPUT { wVk = vk, dwFlags = down ? 0u : 0x0002u } } };
        SendInput(1, new[] { input }, Marshal.SizeOf<INPUT>());
    }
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

    [DllImport("user32.dll")] private static extern int GetSystemMetrics(int nIndex);
    [DllImport("user32.dll", SetLastError = true)] private static extern IntPtr OpenInputDesktop(uint dwFlags, bool fInherit, uint dwDesiredAccess);
    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr OpenDesktop(string lpszDesktop, uint dwFlags, bool fInherit, uint dwDesiredAccess);
    [DllImport("user32.dll", SetLastError = true)] private static extern bool SetThreadDesktop(IntPtr hDesktop);
    [DllImport("user32.dll", SetLastError = true)] private static extern bool CloseDesktop(IntPtr hDesktop);
    [DllImport("user32.dll")] private static extern IntPtr GetDC(IntPtr hWnd);
    [DllImport("user32.dll")] private static extern int ReleaseDC(IntPtr hWnd, IntPtr hDC);
    [DllImport("user32.dll")] private static extern IntPtr GetDesktopWindow();
    [DllImport("user32.dll", SetLastError = true)] private static extern bool PrintWindow(IntPtr hwnd, IntPtr hdcBlt, uint nFlags);
    [DllImport("gdi32.dll", SetLastError = true)] private static extern bool BitBlt(IntPtr hdcDest, int x, int y, int cx, int cy, IntPtr hdcSrc, int x1, int y1, int rop);
    [DllImport("user32.dll", SetLastError = true)] private static extern uint SendInput(uint nInputs, INPUT[] pInputs, int cbSize);
    [StructLayout(LayoutKind.Sequential)] private struct INPUT { public uint type; public InputUnion U; }
    [StructLayout(LayoutKind.Explicit)] private struct InputUnion
    {
        [FieldOffset(0)] public MOUSEINPUT mi;
        [FieldOffset(0)] public KEYBDINPUT ki;
    }
    [StructLayout(LayoutKind.Sequential)] private struct MOUSEINPUT
    {
        public int dx, dy; public uint mouseData, dwFlags, time; public IntPtr dwExtraInfo;
    }
    [StructLayout(LayoutKind.Sequential)] private struct KEYBDINPUT
    {
        public ushort wVk, wScan; public uint dwFlags, time; public IntPtr dwExtraInfo;
    }
}
