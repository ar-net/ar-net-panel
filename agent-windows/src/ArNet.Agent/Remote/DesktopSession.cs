using System.Diagnostics;
using System.Drawing;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;
using System.Text.Json;
using ArNet.Agent.Api;

namespace ArNet.Agent.Remote;

/// <summary>
/// Axence-like remote desktop: JPEG frames to the panel over mTLS + input events from the operator.
/// Capture uses GDI; from Session 0 (Windows service) we try the input desktop of the console session.
/// </summary>
public static class DesktopSession
{
    public static async Task<(bool ok, string log)> RunAsync(AgentApiClient client, JsonElement payload, ILogger log, CancellationToken ct)
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            return (false, "remote desktop is Windows-only");

        var sessionId = payload.TryGetProperty("session_id", out var sid) ? sid.GetString() ?? "" : "";
        var token = payload.TryGetProperty("token", out var tok) ? tok.GetString() ?? "" : "";
        var viewOnly = payload.TryGetProperty("view_only", out var vo) && vo.ValueKind == JsonValueKind.True;
        var fps = payload.TryGetProperty("fps", out var f) && f.TryGetInt32(out var fi) ? Math.Clamp(fi, 1, 10) : 4;
        var quality = payload.TryGetProperty("quality", out var q) && q.TryGetInt32(out var qi) ? Math.Clamp(qi, 20, 90) : 55;
        var maxW = payload.TryGetProperty("max_width", out var mw) && mw.TryGetInt32(out var mwi) ? Math.Clamp(mwi, 640, 2560) : 1600;
        if (string.IsNullOrWhiteSpace(sessionId) || string.IsNullOrWhiteSpace(token))
            return (false, "payload.session_id/token required");

        // Prefer interactive-session helper when service is in Session 0 (or GDI capture is empty).
        var needHelper = ProcessSessionId() == 0 || ScreenLooksEmpty();
        if (needHelper)
        {
            var helper = SessionHelperHost.TryStart(fps, quality, maxW, log, out var helperErr);
            if (helper != null)
                return await RunViaHelperAsync(client, sessionId, token, viewOnly, helper, ct).ConfigureAwait(false);
            log.LogWarning("Remote helper unavailable ({Err}); trying in-process capture", helperErr);
        }

        var note = "";
        try { AttachInputDesktop(); }
        catch (Exception ex) { note = "desktop_attach: " + ex.Message; log.LogWarning(ex, "Remote desktop: attach input desktop failed"); }

        try
        {
            await client.RemoteHelloAsync(sessionId, token, 0, 0, note, ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            return (false, "hello failed: " + ex.Message);
        }

        var interval = TimeSpan.FromMilliseconds(1000.0 / fps);
        long after = 0;
        var encoder = GetJpegEncoder();
        var encParams = new EncoderParameters(1);
        encParams.Param[0] = new EncoderParameter(System.Drawing.Imaging.Encoder.Quality, quality);

        try
        {
            while (!ct.IsCancellationRequested)
            {
                using var frame = CaptureFrame(maxW, out var w, out var h, out var capErr);
                if (frame == null)
                {
                    // Last chance: spawn helper mid-session if in-process GDI failed.
                    var helper = SessionHelperHost.TryStart(fps, quality, maxW, log, out var helperErr);
                    if (helper != null)
                        return await RunViaHelperAsync(client, sessionId, token, viewOnly, helper, ct, alreadyHello: true).ConfigureAwait(false);
                    await client.RemoteByeAsync(sessionId, token, capErr ?? helperErr ?? "capture failed", ct).ConfigureAwait(false);
                    return (false, capErr ?? helperErr ?? "capture failed");
                }
                await using var ms = new MemoryStream();
                frame.Save(ms, encoder!, encParams);
                var jpeg = ms.ToArray();
                await client.RemoteFrameAsync(sessionId, token, jpeg, w, h, ct).ConfigureAwait(false);

                var ev = await client.RemoteEventsAsync(sessionId, token, after, ct).ConfigureAwait(false);
                if (ev.Ended) break;
                if (!viewOnly && ev.Events is { Count: > 0 })
                {
                    foreach (var e in ev.Events)
                    {
                        after = Math.Max(after, e.Seq);
                        ApplyInput(e, w, h);
                    }
                }
                await Task.Delay(interval, ct).ConfigureAwait(false);
            }
            await client.RemoteByeAsync(sessionId, token, "", ct).ConfigureAwait(false);
            return (true, "session ended");
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            try { await client.RemoteByeAsync(sessionId, token, "cancelled", CancellationToken.None).ConfigureAwait(false); } catch { /* ignore */ }
            return (true, "cancelled");
        }
        catch (Exception ex)
        {
            try { await client.RemoteByeAsync(sessionId, token, ex.Message, CancellationToken.None).ConfigureAwait(false); } catch { /* ignore */ }
            return (false, ex.Message);
        }
        finally
        {
            encParams.Dispose();
        }
    }

    private static async Task<(bool ok, string log)> RunViaHelperAsync(
        AgentApiClient client, string sessionId, string token, bool viewOnly,
        SessionHelperHost helper, CancellationToken ct, bool alreadyHello = false)
    {
        using (helper)
        {
            try
            {
                if (!alreadyHello)
                    await client.RemoteHelloAsync(sessionId, token, helper.Width, helper.Height, helper.Note, ct).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                return (false, "hello failed: " + ex.Message);
            }

            long after = 0;
            var w = helper.Width;
            var h = helper.Height;
            var frames = 0;
            using var inputCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            // Pump input independently of frame capture so mouse/keyboard stay responsive.
            var inputPump = Task.Run(async () =>
            {
                if (viewOnly) return;
                while (!inputCts.IsCancellationRequested)
                {
                    try
                    {
                        var ev = await client.RemoteEventsAsync(sessionId, token, after, inputCts.Token).ConfigureAwait(false);
                        if (ev.Ended) { inputCts.Cancel(); return; }
                        if (ev.Events is { Count: > 0 })
                        {
                            foreach (var e in ev.Events)
                            {
                                after = Math.Max(after, e.Seq);
                                helper.SendInput(e);
                            }
                        }
                        else
                            await Task.Delay(25, inputCts.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) { return; }
                    catch { await Task.Delay(100, CancellationToken.None).ConfigureAwait(false); }
                }
            }, inputCts.Token);
            try
            {
                while (!ct.IsCancellationRequested && !inputCts.IsCancellationRequested)
                {
                    var jpeg = await Task.Run(() => helper.ReadFrame(ct), ct).ConfigureAwait(false);
                    if (jpeg == null)
                    {
                        if (frames == 0)
                        {
                            await client.RemoteByeAsync(sessionId, token, "helper exited before first frame", CancellationToken.None).ConfigureAwait(false);
                            return (false, "helper exited before first frame (session/desktop capture?)");
                        }
                        break;
                    }
                    frames++;
                    await client.RemoteFrameAsync(sessionId, token, jpeg, w, h, ct).ConfigureAwait(false);
                }
                await client.RemoteByeAsync(sessionId, token, "", ct).ConfigureAwait(false);
                return (true, "session ended (helper), frames=" + frames);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                try { await client.RemoteByeAsync(sessionId, token, "cancelled", CancellationToken.None).ConfigureAwait(false); } catch { /* ignore */ }
                return (true, "cancelled");
            }
            catch (Exception ex)
            {
                try { await client.RemoteByeAsync(sessionId, token, ex.Message, CancellationToken.None).ConfigureAwait(false); } catch { /* ignore */ }
                return (false, ex.Message);
            }
            finally
            {
                inputCts.Cancel();
                try { await inputPump.ConfigureAwait(false); } catch { /* ignore */ }
            }
        }
    }

    private static int ProcessSessionId()
    {
        try
        {
            using var p = Process.GetCurrentProcess();
            return p.SessionId;
        }
        catch { return -1; }
    }

    private static bool ScreenLooksEmpty()
    {
        try
        {
            var w = GetSystemMetrics(SM_CXVIRTUALSCREEN);
            var h = GetSystemMetrics(SM_CYVIRTUALSCREEN);
            return w < 16 || h < 16;
        }
        catch { return true; }
    }

    private static ImageCodecInfo? GetJpegEncoder() =>
        ImageCodecInfo.GetImageEncoders().FirstOrDefault(c => c.FormatID == ImageFormat.Jpeg.Guid);

    private static Bitmap? CaptureFrame(int maxWidth, out int width, out int height, out string? error)
    {
        width = height = 0;
        error = null;
        try
        {
            var left = GetSystemMetrics(SM_XVIRTUALSCREEN);
            var top = GetSystemMetrics(SM_YVIRTUALSCREEN);
            width = GetSystemMetrics(SM_CXVIRTUALSCREEN);
            height = GetSystemMetrics(SM_CYVIRTUALSCREEN);
            if (width < 16 || height < 16)
            {
                error = "empty screen (session 0?) — agent needs interactive desktop";
                return null;
            }
            var bmp = new Bitmap(width, height, PixelFormat.Format24bppRgb);
            using (var g = Graphics.FromImage(bmp))
            {
                g.CopyFromScreen(left, top, 0, 0, new Size(width, height), CopyPixelOperation.SourceCopy);
            }
            if (width > maxWidth)
            {
                var nh = Math.Max(1, height * maxWidth / width);
                var scaled = new Bitmap(bmp, maxWidth, nh);
                bmp.Dispose();
                width = maxWidth;
                height = nh;
                return scaled;
            }
            return bmp;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return null;
        }
    }

    private static void ApplyInput(RemoteInputEvent e, int screenW, int screenH)
    {
        if (screenW <= 0 || screenH <= 0) return;
        var absX = (int)Math.Clamp(e.X * 65535.0, 0, 65535);
        var absY = (int)Math.Clamp(e.Y * 65535.0, 0, 65535);
        switch (e.Type)
        {
            case "mouse_move":
                SendMouse(absX, absY, MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE);
                break;
            case "mouse_down":
                SendMouse(absX, absY, MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | ButtonDown(e.Button));
                break;
            case "mouse_up":
                SendMouse(absX, absY, MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | ButtonUp(e.Button));
                break;
            case "mouse_wheel":
                SendWheel((int)e.DeltaY);
                break;
            case "key_down":
                SendKey(e.Code ?? e.Key, down: true);
                break;
            case "key_up":
                SendKey(e.Code ?? e.Key, down: false);
                break;
        }
    }

    private static uint ButtonDown(int b) => b switch { 2 => MOUSEEVENTF_RIGHTDOWN, 1 => MOUSEEVENTF_MIDDLEDOWN, _ => MOUSEEVENTF_LEFTDOWN };
    private static uint ButtonUp(int b) => b switch { 2 => MOUSEEVENTF_RIGHTUP, 1 => MOUSEEVENTF_MIDDLEUP, _ => MOUSEEVENTF_LEFTUP };

    private static void SendMouse(int absX, int absY, uint flags)
    {
        var input = new INPUT
        {
            type = INPUT_MOUSE,
            U = new InputUnion
            {
                mi = new MOUSEINPUT { dx = absX, dy = absY, dwFlags = flags },
            },
        };
        SendInput(1, new[] { input }, Marshal.SizeOf<INPUT>());
    }

    private static void SendWheel(int delta)
    {
        var input = new INPUT
        {
            type = INPUT_MOUSE,
            U = new InputUnion { mi = new MOUSEINPUT { mouseData = (uint)delta, dwFlags = MOUSEEVENTF_WHEEL } },
        };
        SendInput(1, new[] { input }, Marshal.SizeOf<INPUT>());
    }

    private static void SendKey(string? code, bool down)
    {
        var vk = MapKey(code);
        if (vk == 0) return;
        var input = new INPUT
        {
            type = INPUT_KEYBOARD,
            U = new InputUnion
            {
                ki = new KEYBDINPUT { wVk = vk, dwFlags = down ? 0u : KEYEVENTF_KEYUP },
            },
        };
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
        "MetaLeft" or "MetaRight" => 0x5B,
        _ when !string.IsNullOrEmpty(code) && code.Length == 1 => (ushort)char.ToUpperInvariant(code[0]),
        _ when code is { Length: > 1 } && code.StartsWith("Key", StringComparison.Ordinal) && code.Length == 4
            => (ushort)char.ToUpperInvariant(code[3]),
        _ when code is { Length: > 1 } && code.StartsWith("Digit", StringComparison.Ordinal) && code.Length == 6
            => (ushort)code[5],
        _ => 0,
    };

    private static void AttachInputDesktop()
    {
        var hDesk = OpenInputDesktop(0, false, DESKTOP_GENERIC);
        if (hDesk == IntPtr.Zero) return;
        SetThreadDesktop(hDesk);
    }

    private const uint INPUT_MOUSE = 0, INPUT_KEYBOARD = 1;
    private const uint MOUSEEVENTF_MOVE = 0x0001, MOUSEEVENTF_LEFTDOWN = 0x0002, MOUSEEVENTF_LEFTUP = 0x0004;
    private const uint MOUSEEVENTF_RIGHTDOWN = 0x0008, MOUSEEVENTF_RIGHTUP = 0x0010;
    private const uint MOUSEEVENTF_MIDDLEDOWN = 0x0020, MOUSEEVENTF_MIDDLEUP = 0x0040;
    private const uint MOUSEEVENTF_WHEEL = 0x0800, MOUSEEVENTF_ABSOLUTE = 0x8000;
    private const uint KEYEVENTF_KEYUP = 0x0002;
    private const uint DESKTOP_GENERIC = 0x10000000;

    private const int SM_XVIRTUALSCREEN = 76, SM_YVIRTUALSCREEN = 77, SM_CXVIRTUALSCREEN = 78, SM_CYVIRTUALSCREEN = 79;

    [DllImport("user32.dll")]
    private static extern int GetSystemMetrics(int nIndex);
    [DllImport("user32.dll", SetLastError = true)]
    private static extern uint SendInput(uint nInputs, INPUT[] pInputs, int cbSize);
    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr OpenInputDesktop(uint dwFlags, bool fInherit, uint dwDesiredAccess);
    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool SetThreadDesktop(IntPtr hDesktop);

    [StructLayout(LayoutKind.Sequential)]
    private struct INPUT { public uint type; public InputUnion U; }
    [StructLayout(LayoutKind.Explicit)]
    private struct InputUnion
    {
        [FieldOffset(0)] public MOUSEINPUT mi;
        [FieldOffset(0)] public KEYBDINPUT ki;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct MOUSEINPUT
    {
        public int dx, dy;
        public uint mouseData, dwFlags, time;
        public IntPtr dwExtraInfo;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct KEYBDINPUT
    {
        public ushort wVk, wScan;
        public uint dwFlags, time;
        public IntPtr dwExtraInfo;
    }
}

public sealed class RemoteEventsResponse
{
    [System.Text.Json.Serialization.JsonPropertyName("ended")]
    public bool Ended { get; set; }
    [System.Text.Json.Serialization.JsonPropertyName("view_only")]
    public bool ViewOnly { get; set; }
    [System.Text.Json.Serialization.JsonPropertyName("events")]
    public List<RemoteInputEvent> Events { get; set; } = new();
}

public sealed class RemoteInputEvent
{
    [System.Text.Json.Serialization.JsonPropertyName("type")]
    public string Type { get; set; } = "";
    [System.Text.Json.Serialization.JsonPropertyName("x")]
    public double X { get; set; }
    [System.Text.Json.Serialization.JsonPropertyName("y")]
    public double Y { get; set; }
    [System.Text.Json.Serialization.JsonPropertyName("button")]
    public int Button { get; set; }
    [System.Text.Json.Serialization.JsonPropertyName("delta_y")]
    public double DeltaY { get; set; }
    [System.Text.Json.Serialization.JsonPropertyName("key")]
    public string? Key { get; set; }
    [System.Text.Json.Serialization.JsonPropertyName("code")]
    public string? Code { get; set; }
    [System.Text.Json.Serialization.JsonPropertyName("seq")]
    public long Seq { get; set; }
}
