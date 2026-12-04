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
        var left = GetSystemMetrics(76);
        var top = GetSystemMetrics(77);
        var width = GetSystemMetrics(78);
        var height = GetSystemMetrics(79);
        WriteMsg(pipe, MsgHello, Encoding.UTF8.GetBytes($"{{\"width\":{width},\"height\":{height}}}"));

        var encoder = ImageCodecInfo.GetImageEncoders().First(c => c.FormatID == ImageFormat.Jpeg.Guid);
        using var encParams = new EncoderParameters(1);
        encParams.Param[0] = new EncoderParameter(System.Drawing.Imaging.Encoder.Quality, (long)quality);
        var interval = TimeSpan.FromMilliseconds(1000.0 / fps);
        using var cts = new CancellationTokenSource();

        var reader = Task.Run(() =>
        {
            try
            {
                while (!cts.IsCancellationRequested && pipe.IsConnected)
                {
                    var (type, payload) = ReadMsg(pipe);
                    if (type == MsgQuit) { cts.Cancel(); break; }
                    if (type == MsgInput) ApplyInput(payload, width, height);
                }
            }
            catch { cts.Cancel(); }
        });

        try
        {
            while (!cts.IsCancellationRequested && pipe.IsConnected)
            {
                using var frame = Capture(left, top, width, height, maxW, out var w, out var h);
                if (frame == null) break;
                using var ms = new MemoryStream();
                frame.Save(ms, encoder, encParams);
                WriteMsg(pipe, MsgFrame, ms.ToArray());
                _ = w; _ = h;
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

    private static Bitmap? Capture(int left, int top, int width, int height, int maxW, out int outW, out int outH)
    {
        outW = width; outH = height;
        if (width < 16 || height < 16) return null;
        var bmp = new Bitmap(width, height, PixelFormat.Format24bppRgb);
        using (var g = Graphics.FromImage(bmp))
            g.CopyFromScreen(left, top, 0, 0, new Size(width, height), CopyPixelOperation.SourceCopy);
        if (width > maxW)
        {
            var nh = Math.Max(1, height * maxW / width);
            var scaled = new Bitmap(bmp, maxW, nh);
            bmp.Dispose();
            outW = maxW; outH = nh;
            return scaled;
        }
        return bmp;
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
