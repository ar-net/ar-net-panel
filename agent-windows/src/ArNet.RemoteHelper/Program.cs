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
                    if (frame == null || IsMostlyBlack(frame))
                    {
                        frame?.Dispose();
                        frame = CaptureOnFreshDesktop(null, maxW, out w, out h)
                                ?? CaptureOnFreshDesktop("Winlogon", maxW, out w, out h)
                                ?? CaptureOnFreshDesktop("Default", maxW, out w, out h);
                    }
                    if (frame != null)
                    {
                        using var ms = new MemoryStream();
                        frame.Save(ms, encoder, encParams);
                        var jpeg = ms.ToArray();
                        if (jpeg.Length > 100 && jpeg[0] == 0xFF && jpeg[1] == 0xD8)
                            WriteMsg(pipe, MsgFrame, jpeg);
                        _ = w; _ = h;
                    }
                }
                catch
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
            try { inputThread.Join(1500); } catch { /* ignore */ }
            try { reader.Wait(2000); } catch { /* ignore */ }
        }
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
        if (!t.Join(8000))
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
            EnumWindows((hwnd, _) =>
            {
                try
                {
                    if (!IsWindowVisible(hwnd) || IsIconic(hwnd)) return true;
                    if (!GetWindowRect(hwnd, out var rc)) return true;
                    var w = rc.Right - rc.Left;
                    var h = rc.Bottom - rc.Top;
                    if (w < 8 || h < 8 || w > 8192 || h > 8192) return true;
                    // Skip cloaked UWP / invisible layered shells when possible.
                    if (GetWindowLong(hwnd, -20) is var ex && (ex & 0x00000080) != 0) // WS_EX_TOOLWINDOW only — still allow tray
                    {
                        // keep tool windows; many RDP apps use them
                    }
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

    private static bool IsMostlyBlack(Bitmap bmp)
    {
        long sum = 0;
        var n = 0;
        for (var y = 0; y < bmp.Height; y += Math.Max(1, bmp.Height / 16))
        for (var x = 0; x < bmp.Width; x += Math.Max(1, bmp.Width / 16))
        {
            var c = bmp.GetPixel(x, y);
            sum += c.R + c.G + c.B;
            n++;
        }
        return n > 0 && sum / (double)(n * 3) < 12.0;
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
