using System.Diagnostics;
using System.Drawing;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;
using System.Text.Json;
using ArNet.Agent.Api;

namespace ArNet.Agent.Remote;

/// <summary>
/// Remote desktop: JPEG frames to the panel over mTLS + input events from the operator.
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
        var blockInput = !viewOnly && payload.TryGetProperty("block_input", out var bi)
            && (bi.ValueKind == JsonValueKind.True
                || (bi.ValueKind == JsonValueKind.String && bi.GetString() is "1" or "true" or "yes"));
        if (payload.TryGetProperty("monitor_index", out var mi) && mi.TryGetInt32(out var monIdx))
            RemoteControl.SetMonitorIndexBootstrap(Math.Clamp(monIdx, 0, 15));
        var requireConsent = payload.TryGetProperty("require_consent", out var rc)
            && (rc.ValueKind == JsonValueKind.True
                || (rc.ValueKind == JsonValueKind.String && rc.GetString() is "1" or "true" or "yes"));
        var operatorHint = payload.TryGetProperty("operator", out var op) ? op.GetString()
            : payload.TryGetProperty("requested_by", out var rb) ? rb.GetString() : null;
        var fps = payload.TryGetProperty("fps", out var f) && f.TryGetInt32(out var fi) ? Math.Clamp(fi, 1, 15) : 8;
        var quality = payload.TryGetProperty("quality", out var q) && q.TryGetInt32(out var qi) ? Math.Clamp(qi, 20, 90) : 70;
        var maxW = payload.TryGetProperty("max_width", out var mw) && mw.TryGetInt32(out var mwi) ? Math.Clamp(mwi, 640, 2560) : 1920;
        var useRelay = payload.TryGetProperty("use_relay", out var ur)
            && (ur.ValueKind == JsonValueKind.True
                || (ur.ValueKind == JsonValueKind.String && ur.GetString() is "1" or "true" or "yes"));
        if (string.IsNullOrWhiteSpace(sessionId) || string.IsNullOrWhiteSpace(token))
            return (false, "payload.session_id/token required");

        if (requireConsent && OperatingSystem.IsWindows())
        {
            if (!UserConsent.RequestRemoteDesktop(operatorHint, log))
                return (false, "user declined remote desktop (or consent timed out)");
        }

        using var inputBlock = RemoteControl.BeginSessionBlock(blockInput, log);

        // Prefer interactive-session helper when service is in Session 0 (or GDI capture is empty).
        var needHelper = ProcessSessionId() == 0 || ScreenLooksEmpty();
        if (needHelper)
            return await RunWithHelperRespawnAsync(client, sessionId, token, viewOnly, useRelay, fps, quality, maxW, log, ct).ConfigureAwait(false);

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
                    // Fall over to helper + respawn loop (RDP-like continuity).
                    return await RunWithHelperRespawnAsync(client, sessionId, token, viewOnly, useRelay, fps, quality, maxW, log, ct, alreadyHello: true).ConfigureAwait(false);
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

    /// <summary>
    /// Keep the panel remote session alive across helper deaths (typical at interactive logon
    /// when Winlogon tears down processes). Respawn like an RDP reconnect within the same session.
    /// </summary>
    private static async Task<(bool ok, string log)> RunWithHelperRespawnAsync(
        AgentApiClient client, string sessionId, string token, bool viewOnly, bool useRelay,
        int fps, int quality, int maxW, ILogger log, CancellationToken ct, bool alreadyHello = false)
    {
        var totalFrames = 0;
        var respawns = 0;
        const int maxRespawns = 12;
        long after = 0;
        var helloSent = alreadyHello;
        string lastErr = "";
        await using var channel = new RemoteChannel(client, sessionId, token, log, useRelay);

        while (!ct.IsCancellationRequested)
        {
            var helper = SessionHelperHost.TryStart(fps, quality, maxW, log, out var helperErr);
            if (helper == null)
            {
                lastErr = helperErr;
                if (totalFrames == 0 && respawns == 0)
                {
                    log.LogWarning("Remote helper unavailable ({Err})", helperErr);
                    try { await client.RemoteByeAsync(sessionId, token, helperErr, ct).ConfigureAwait(false); } catch { /* ignore */ }
                    return (false, helperErr);
                }
                respawns++;
                if (respawns > maxRespawns)
                {
                    var msg = "helper respawn exhausted: " + lastErr;
                    try { await client.RemoteByeAsync(sessionId, token, msg, CancellationToken.None).ConfigureAwait(false); } catch { /* ignore */ }
                    return (false, msg);
                }
                log.LogWarning("Remote helper start failed ({Err}); retry {N}/{Max}", helperErr, respawns, maxRespawns);
                try { await Task.Delay(TimeSpan.FromMilliseconds(400 + respawns * 200), ct).ConfigureAwait(false); }
                catch (OperationCanceledException) { break; }
                continue;
            }

            var framesBefore = totalFrames;
            var hop = await RunOneHelperHopAsync(client, channel, sessionId, token, viewOnly, helper, ct,
                helloSent, after, totalFrames, log).ConfigureAwait(false);
            helloSent = hop.HelloSent;
            after = hop.After;
            totalFrames = hop.TotalFrames;
            // Successful streaming resets the budget — mid-session stalls must not burn logon retries.
            if (totalFrames > framesBefore)
                respawns = 0;

            if (hop.Result == HelperHopResult.ServerEnded)
            {
                try { await client.RemoteByeAsync(sessionId, token, "", CancellationToken.None).ConfigureAwait(false); } catch { /* ignore */ }
                return (true, "session ended (helper), frames=" + totalFrames + ", respawns=" + respawns);
            }
            if (hop.Result == HelperHopResult.Cancelled)
            {
                try { await client.RemoteByeAsync(sessionId, token, "cancelled", CancellationToken.None).ConfigureAwait(false); } catch { /* ignore */ }
                return (true, "cancelled");
            }
            if (hop.Result == HelperHopResult.Fatal)
            {
                var msg = string.IsNullOrWhiteSpace(lastErr) ? "remote helper fatal error" : lastErr;
                try { await client.RemoteByeAsync(sessionId, token, msg, CancellationToken.None).ConfigureAwait(false); } catch { /* ignore */ }
                return (false, msg);
            }

            // HelperDied — RDP-like: keep panel session, spawn into post-logon user desktop.
            respawns++;
            lastErr = "helper exited after frames=" + totalFrames;
            if (respawns > maxRespawns)
            {
                var msg = "helper respawn exhausted after logon/desktop switch";
                try { await client.RemoteByeAsync(sessionId, token, msg, CancellationToken.None).ConfigureAwait(false); } catch { /* ignore */ }
                return (false, msg);
            }
            log.LogWarning("Remote helper exited (stall/logon/desktop); respawning {N}/{Max}, frames so far={F}",
                respawns, maxRespawns, totalFrames);
            try { await Task.Delay(TimeSpan.FromMilliseconds(300 + respawns * 150), ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }
        }

        try { await client.RemoteByeAsync(sessionId, token, "cancelled", CancellationToken.None).ConfigureAwait(false); } catch { /* ignore */ }
        return (true, "cancelled");
    }

    private enum HelperHopResult { HelperDied, ServerEnded, Cancelled, Fatal }

    private readonly record struct HelperHop(
        HelperHopResult Result, bool HelloSent, long After, int TotalFrames);

    private static async Task<HelperHop> RunOneHelperHopAsync(
        AgentApiClient client, RemoteChannel channel, string sessionId, string token, bool viewOnly,
        SessionHelperHost helper, CancellationToken ct,
        bool helloSent, long after, int totalFrames, ILogger log)
    {
        using (helper)
        {
            try
            {
                if (!helloSent)
                {
                    await client.RemoteHelloAsync(sessionId, token, helper.Width, helper.Height, helper.Note, ct,
                        helper.Desktop, helper.SecureDesktop, string.IsNullOrEmpty(helper.Phase) ? "switching" : helper.Phase).ConfigureAwait(false);
                    helloSent = true;
                }
            }
            catch (Exception ex)
            {
                log.LogWarning(ex, "Remote hello failed");
                return new HelperHop(HelperHopResult.Fatal, helloSent, after, totalFrames);
            }

            var w = helper.Width > 0 ? helper.Width : 1024;
            var h = helper.Height > 0 ? helper.Height : 768;
            using var inputCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            var afterLocal = after;
            channel.OnInput = viewOnly ? null : helper.SendInput;
            try { await channel.EnsureConnectedAsync(ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { return new HelperHop(HelperHopResult.Cancelled, helloSent, after, totalFrames); }
            var inputPump = Task.Run(async () =>
            {
                if (viewOnly) return;
                while (!inputCts.IsCancellationRequested)
                {
                    try
                    {
                        if (channel.Connected)
                        {
                            // Input arrives over the tunnel; HTTP polling only while it is down.
                            await Task.Delay(200, inputCts.Token).ConfigureAwait(false);
                            continue;
                        }
                        using var pollCts = CancellationTokenSource.CreateLinkedTokenSource(inputCts.Token);
                        pollCts.CancelAfter(TimeSpan.FromSeconds(10));
                        var pollStarted = Stopwatch.GetTimestamp();
                        var ev = await client.RemoteEventsAsync(sessionId, token, afterLocal, pollCts.Token, waitMs: 2000).ConfigureAwait(false);
                        if (ev.Ended) { inputCts.Cancel(); return; }
                        if (ev.Events is { Count: > 0 })
                        {
                            foreach (var e in ev.Events)
                            {
                                afterLocal = Math.Max(afterLocal, e.Seq);
                                helper.SendInput(e);
                            }
                        }
                        else if (Stopwatch.GetElapsedTime(pollStarted) < TimeSpan.FromMilliseconds(50))
                            await Task.Delay(25, inputCts.Token).ConfigureAwait(false); // server without long-poll
                    }
                    catch (OperationCanceledException) when (inputCts.IsCancellationRequested) { return; }
                    catch { await Task.Delay(100, CancellationToken.None).ConfigureAwait(false); }
                }
            }, inputCts.Token);

            HelperHopResult result;
            (string? Desktop, bool Secure, string? Phase) sentState = (null, false, "\0");
            try
            {
                while (!ct.IsCancellationRequested && !inputCts.IsCancellationRequested)
                {
                    SessionHelperHost.FramePacket? packet;
                    try
                    {
                        packet = await Task.Run(() => helper.ReadFrame(ct), ct).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (ct.IsCancellationRequested)
                    {
                        result = HelperHopResult.Cancelled;
                        return new HelperHop(result, helloSent, afterLocal, totalFrames);
                    }
                    catch (Exception ex)
                    {
                        // Broken pipe / helper crash during logon — respawn.
                        log.LogWarning(ex, "Remote helper read failed; will respawn");
                        result = HelperHopResult.HelperDied;
                        return new HelperHop(result, helloSent, afterLocal, totalFrames);
                    }

                    if (packet == null)
                    {
                        // Helper quit (common at interactive logon). Respawn instead of ending the panel session.
                        result = HelperHopResult.HelperDied;
                        return new HelperHop(result, helloSent, afterLocal, totalFrames);
                    }

                    var frame = packet.Value;
                    if (helper.Width > 0) w = helper.Width;
                    if (helper.Height > 0) h = helper.Height;
                    totalFrames++;
                    if (channel.Ended)
                    {
                        result = HelperHopResult.ServerEnded;
                        return new HelperHop(result, helloSent, afterLocal, totalFrames);
                    }
                    var uploaded = false;
                    if (!frame.IsRect && await channel.EnsureConnectedAsync(ct).ConfigureAwait(false))
                    {
                        var state = (helper.Desktop, helper.SecureDesktop, helper.Phase);
                        if (state != sentState && await channel.SendStateAsync(helper.Desktop, helper.SecureDesktop, helper.Phase, ct).ConfigureAwait(false))
                            sentState = state;
                        uploaded = await channel.SendFrameAsync(frame.Jpeg, w, h, ct).ConfigureAwait(false);
                    }
                    for (var attempt = 0; attempt < 3 && !uploaded; attempt++)
                    {
                        try
                        {
                            using var uploadCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                            uploadCts.CancelAfter(TimeSpan.FromSeconds(10));
                            if (frame.IsRect)
                            {
                                await client.RemoteFrameAsync(sessionId, token, frame.Jpeg, w, h, uploadCts.Token,
                                    helper.Desktop, helper.SecureDesktop, helper.Phase,
                                    frame.X, frame.Y, frame.W, frame.H).ConfigureAwait(false);
                            }
                            else
                            {
                                await client.RemoteFrameAsync(sessionId, token, frame.Jpeg, w, h, uploadCts.Token,
                                    helper.Desktop, helper.SecureDesktop, helper.Phase).ConfigureAwait(false);
                            }
                            uploaded = true;
                        }
                        catch (OperationCanceledException) when (ct.IsCancellationRequested)
                        {
                            result = HelperHopResult.Cancelled;
                            return new HelperHop(result, helloSent, afterLocal, totalFrames);
                        }
                        catch (AgentApiException ex) when (ex.Status == 410)
                        {
                            log.LogInformation("Remote session ended by panel ({Code})", ex.Code);
                            result = HelperHopResult.ServerEnded;
                            return new HelperHop(result, helloSent, afterLocal, totalFrames);
                        }
                        catch (Exception ex)
                        {
                            log.LogWarning(ex, "Remote frame upload failed (attempt {N})", attempt + 1);
                            if (attempt == 2)
                            {
                                // Network hiccup: drop this frame, keep the helper alive; the next
                                // frame is a full keyframe, so the viewer resyncs on its own.
                                break;
                            }
                            try { await Task.Delay(150 * (attempt + 1), ct).ConfigureAwait(false); }
                            catch (OperationCanceledException) when (ct.IsCancellationRequested)
                            {
                                result = HelperHopResult.Cancelled;
                                return new HelperHop(result, helloSent, afterLocal, totalFrames);
                            }
                        }
                    }
                }

                result = inputCts.IsCancellationRequested && !ct.IsCancellationRequested
                    ? HelperHopResult.ServerEnded
                    : HelperHopResult.Cancelled;
                return new HelperHop(result, helloSent, afterLocal, totalFrames);
            }
            finally
            {
                channel.OnInput = null;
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
            var vw = GetSystemMetrics(SM_CXVIRTUALSCREEN);
            var vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
            if (vw < 16 || vh < 16)
            {
                error = "empty screen (session 0?) — agent needs interactive desktop";
                return null;
            }
            width = vw; height = vh;
            var bmp = new Bitmap(vw, vh, PixelFormat.Format24bppRgb);
            using (var g = Graphics.FromImage(bmp))
            {
                g.CopyFromScreen(left, top, 0, 0, new Size(vw, vh), CopyPixelOperation.SourceCopy);
            }
            // CopyFromScreen omits the hardware cursor — paint a solid arrow AFTER downscale
            // so it stays JPEG-visible at a fixed pixel size (DrawIconEx/alpha failed in 0.12.3).
            float scaleX = 1f, scaleY = 1f;
            if (vw > maxWidth)
            {
                var nh = Math.Max(1, vh * maxWidth / vw);
                scaleX = maxWidth / (float)vw;
                scaleY = nh / (float)vh;
                var scaled = new Bitmap(bmp, maxWidth, nh);
                bmp.Dispose();
                bmp = scaled;
                width = maxWidth; height = nh;
            }
            DrawCursorOverlay(bmp, left, top, scaleX, scaleY);
            ApplyScreenMaskOverlay(bmp);
            return bmp;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return null;
        }
    }

    /// <summary>Paint an opaque black rectangle over the normalized mask (support privacy).</summary>
    private static void ApplyScreenMaskOverlay(Bitmap bmp)
    {
        var mask = RemoteControl.ScreenMask;
        if (mask is null) return;
        var (nx, ny, nw, nh) = mask.Value;
        var x = (int)(nx * bmp.Width);
        var y = (int)(ny * bmp.Height);
        var w = Math.Max(1, (int)(nw * bmp.Width));
        var h = Math.Max(1, (int)(nh * bmp.Height));
        using var g = Graphics.FromImage(bmp);
        using var brush = new SolidBrush(Color.Black);
        g.FillRectangle(brush, x, y, w, h);
    }

    private static void AttachInputDesktop()
    {
        var h = OpenInputDesktop(0, true, 0x10000000);
        if (h == IntPtr.Zero) return;
        SetThreadDesktop(h);
    }

    private static void ApplyInput(RemoteInputEvent e, int screenW, int screenH)
    {
        try
        {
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
                    SendKey(e.Code ?? e.Key, true);
                    break;
                case "key_up":
                    SendKey(e.Code ?? e.Key, false);
                    break;
            }
        }
        catch { /* ignore */ }
        _ = screenW; _ = screenH;
    }

    private const uint MOUSEEVENTF_MOVE = 0x0001, MOUSEEVENTF_LEFTDOWN = 0x0002, MOUSEEVENTF_LEFTUP = 0x0004,
        MOUSEEVENTF_RIGHTDOWN = 0x0008, MOUSEEVENTF_RIGHTUP = 0x0010, MOUSEEVENTF_MIDDLEDOWN = 0x0020,
        MOUSEEVENTF_MIDDLEUP = 0x0040, MOUSEEVENTF_WHEEL = 0x0800, MOUSEEVENTF_ABSOLUTE = 0x8000;

    private static uint ButtonDown(int b) => b switch { 2 => MOUSEEVENTF_RIGHTDOWN, 1 => MOUSEEVENTF_MIDDLEDOWN, _ => MOUSEEVENTF_LEFTDOWN };
    private static uint ButtonUp(int b) => b switch { 2 => MOUSEEVENTF_RIGHTUP, 1 => MOUSEEVENTF_MIDDLEUP, _ => MOUSEEVENTF_LEFTUP };

    private static void SendMouse(int absX, int absY, uint flags)
    {
        var input = new INPUT { type = 0, U = new InputUnion { mi = new MOUSEINPUT { dx = absX, dy = absY, dwFlags = flags } } };
        SendInput(1, new[] { input }, Marshal.SizeOf<INPUT>());
    }
    private static void SendWheel(int delta)
    {
        var input = new INPUT
        {
            type = 0,
            U = new InputUnion { mi = new MOUSEINPUT { mouseData = (uint)delta, dwFlags = MOUSEEVENTF_WHEEL } },
        };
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

    /// <summary>
    /// CopyFromScreen omits the hardware cursor. Always paint a solid high-contrast arrow
    /// at the scaled cursor tip — DrawIconEx/32bpp overlay was unreliable on 24bpp JPEG.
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
            if (tipX < -8 || tipY < -8 || tipX >= bmp.Width + 8 || tipY >= bmp.Height + 8) return;

            using var g = Graphics.FromImage(bmp);
            g.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.None;
            DrawSolidArrow(g, tipX, tipY);
        }
        catch { /* best-effort */ }
    }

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
        g.FillRectangle(Brushes.Red, tipX, tipY, 2, 2);
    }

    private const int SM_CXVIRTUALSCREEN = 78, SM_CYVIRTUALSCREEN = 79, SM_XVIRTUALSCREEN = 76, SM_YVIRTUALSCREEN = 77;
    private const int IDC_ARROW = 32512;
    private const uint DI_NORMAL = 0x0003;
    private const uint DI_DEFAULTSIZE = 0x0008;
    [DllImport("user32.dll")] private static extern int GetSystemMetrics(int nIndex);
    [DllImport("user32.dll", SetLastError = true)] private static extern IntPtr OpenInputDesktop(uint dwFlags, bool fInherit, uint dwDesiredAccess);
    [DllImport("user32.dll", SetLastError = true)] private static extern bool SetThreadDesktop(IntPtr hDesktop);
    [DllImport("user32.dll", SetLastError = true)] private static extern uint SendInput(uint nInputs, INPUT[] pInputs, int cbSize);
    [DllImport("user32.dll")] private static extern bool GetCursorInfo(ref CURSORINFO pci);
    [DllImport("user32.dll")] private static extern bool GetIconInfo(IntPtr hIcon, out ICONINFO piconinfo);
    [DllImport("user32.dll")] private static extern bool DrawIconEx(IntPtr hdc, int xLeft, int yTop, IntPtr hIcon, int cxWidth, int cyWidth, uint istepIfAniCur, IntPtr hbrFlickerFreeDraw, uint diFlags);
    [DllImport("user32.dll")] private static extern bool DrawIcon(IntPtr hDC, int X, int Y, IntPtr hIcon);
    [DllImport("user32.dll")] private static extern IntPtr LoadCursor(IntPtr hInstance, int lpCursorName);
    [DllImport("gdi32.dll")] private static extern bool DeleteObject(IntPtr hObject);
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
        public int fIcon; // BOOL (4 bytes)
        public uint xHotspot;
        public uint yHotspot;
        public IntPtr hbmMask;
        public IntPtr hbmColor;
    }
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
