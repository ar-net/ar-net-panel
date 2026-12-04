using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace ArNet.Agent.Remote;

/// <summary>
/// Spawns <c>ArNetRemoteHelper.exe</c> in the active console session and talks over a named pipe.
/// Used when the agent service runs in Session 0 and cannot capture the interactive desktop itself.
/// The service creates the pipe (server); the helper connects as client.
/// </summary>
internal sealed class SessionHelperHost : IDisposable
{
    private const uint Magic = 0x524E5441;
    private const byte MsgHello = 1, MsgFrame = 2, MsgInput = 3, MsgQuit = 4;

    private readonly string _pipeName;
    private Process? _proc;
    private NamedPipeServerStream? _pipe;
    private readonly object _writeGate = new();

    public int Width { get; private set; }
    public int Height { get; private set; }
    public string Note { get; private set; } = "helper_session";

    private SessionHelperHost(string pipeName) => _pipeName = pipeName;

    public static SessionHelperHost? TryStart(int fps, int quality, int maxWidth, ILogger log, out string error)
    {
        error = "";
        if (!OperatingSystem.IsWindows()) { error = "windows only"; return null; }
        var helper = RemoteHelperBootstrap.EnsureOnDisk(log) ?? ResolveHelperPath();
        if (helper == null || !File.Exists(helper))
        {
            error = "brak ArNetRemoteHelper.exe obok agenta";
            return null;
        }

        var pipeName = "arnet-remote-" + Guid.NewGuid().ToString("N");
        var host = new SessionHelperHost(pipeName);
        try
        {
            host._pipe = CreatePipe(pipeName);
            if (!host.LaunchInActiveSession(helper, fps, quality, maxWidth, out error))
            {
                host.Dispose();
                return null;
            }
            // Wait for helper to connect (CreateProcessAsUser + CLR start).
            var connected = host._pipe.WaitForConnectionAsync().Wait(20_000);
            if (!connected || !host._pipe.IsConnected)
            {
                error = "helper nie połączył się z pipe (timeout)";
                host.Dispose();
                return null;
            }
            var (type, payload) = host.ReadMsg();
            if (type != MsgHello)
            {
                error = "helper nie wysłał HELLO";
                host.Dispose();
                return null;
            }
            using var doc = JsonDocument.Parse(payload);
            host.Width = doc.RootElement.TryGetProperty("width", out var w) ? w.GetInt32() : 0;
            host.Height = doc.RootElement.TryGetProperty("height", out var h) ? h.GetInt32() : 0;
            log.LogInformation("Remote helper connected ({W}x{H}) via pipe {Pipe}", host.Width, host.Height, pipeName);
            return host;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            host.Dispose();
            return null;
        }
    }

    public byte[]? ReadFrame(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            var (type, payload) = ReadMsg();
            if (type == MsgQuit) return null;
            if (type == MsgFrame) return payload;
        }
        return null;
    }

    public void SendInput(RemoteInputEvent e)
    {
        var json = JsonSerializer.Serialize(new
        {
            type = e.Type,
            x = e.X,
            y = e.Y,
            button = e.Button,
            delta_y = e.DeltaY,
            key = e.Key,
            code = e.Code,
        });
        WriteMsg(MsgInput, Encoding.UTF8.GetBytes(json));
    }

    public void Dispose()
    {
        try { WriteMsg(MsgQuit, Array.Empty<byte>()); } catch { /* ignore */ }
        try { _pipe?.Dispose(); } catch { /* ignore */ }
        try
        {
            if (_proc is { HasExited: false })
            {
                _proc.Kill(entireProcessTree: true);
                _proc.WaitForExit(3000);
            }
        }
        catch { /* ignore */ }
        _proc?.Dispose();
    }

    private static NamedPipeServerStream CreatePipe(string name)
    {
        // Allow Authenticated Users + SYSTEM so the interactive-session helper can connect.
        var security = new PipeSecurity();
        security.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
            PipeAccessRights.ReadWrite, AccessControlType.Allow));
        return NamedPipeServerStreamAcl.Create(
            name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous,
            0, 0, security);
    }

    private static string? ResolveHelperPath()
    {
        var dir = Path.GetDirectoryName(Environment.ProcessPath)
                  ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "ArNet", "Agent");
        var p = Path.Combine(dir, "ArNetRemoteHelper.exe");
        return File.Exists(p) ? p : null;
    }

    private bool LaunchInActiveSession(string helperExe, int fps, int quality, int maxWidth, out string error)
    {
        error = "";
        // Prefer the interactive user session (RDP/console Active), not only the physical console.
        // MAPY/STRAZ often have the operator on RDP while console session 1 is empty/locked.
        if (!TryResolveInteractiveSession(out var sessionId, out var sessNote))
        {
            error = "brak interaktywnej sesji użytkownika (nikt nie jest zalogowany)";
            return false;
        }
        Note = "helper_session:" + sessNote;
        if (!WTSQueryUserToken(sessionId, out var userToken) || userToken == IntPtr.Zero)
        {
            error = "WTSQueryUserToken failed for session " + sessionId + " (win32=" + Marshal.GetLastWin32Error() + ")";
            return LaunchCurrent(helperExe, fps, quality, maxWidth, out error);
        }

        try
        {
            if (!DuplicateTokenEx(userToken, 0x10000000, IntPtr.Zero, 2, 1, out var primary) || primary == IntPtr.Zero)
            {
                error = "DuplicateTokenEx failed";
                return false;
            }
            try
            {
                var cmd = $"\"{helperExe}\" --pipe {_pipeName} --fps {fps} --quality {quality} --max-width {maxWidth}";
                var si = new STARTUPINFO { cb = Marshal.SizeOf<STARTUPINFO>(), lpDesktop = "winsta0\\default" };
                // Do not use CREATE_NO_WINDOW — helper is WinExe and must stay on the interactive desktop.
                if (!CreateProcessAsUser(primary, null, new StringBuilder(cmd), IntPtr.Zero, IntPtr.Zero, false,
                        0, IntPtr.Zero, Path.GetDirectoryName(helperExe), ref si, out var pi))
                {
                    error = "CreateProcessAsUser failed: " + Marshal.GetLastWin32Error() + " session=" + sessionId;
                    return false;
                }
                CloseHandle(pi.hThread);
                _proc = Process.GetProcessById(pi.dwProcessId);
                CloseHandle(pi.hProcess);
                return true;
            }
            finally { CloseHandle(primary); }
        }
        finally { CloseHandle(userToken); }
    }

    /// <summary>
    /// Picks the best logged-on interactive session: Active → Connected → Disconnected (still has a desktop).
    /// Skips session 0 (services). Falls back to the console session id when enumeration fails.
    /// </summary>
    private static bool TryResolveInteractiveSession(out uint sessionId, out string note)
    {
        sessionId = 0;
        note = "";
        uint bestId = 0;
        var bestScore = -1;
        string bestLabel = "";

        if (WTSEnumerateSessions(IntPtr.Zero, 0, 1, out var pInfo, out var count) && pInfo != IntPtr.Zero)
        {
            try
            {
                var size = Marshal.SizeOf<WTS_SESSION_INFO>();
                for (var i = 0; i < count; i++)
                {
                    var s = Marshal.PtrToStructure<WTS_SESSION_INFO>(IntPtr.Add(pInfo, i * size));
                    if (s.SessionId <= 0) continue; // skip Session 0
                    if (s.State is not (WTS_CONNECTSTATE_CLASS.Active or WTS_CONNECTSTATE_CLASS.Connected or WTS_CONNECTSTATE_CLASS.Disconnected))
                        continue;
                    var user = QuerySessionString(s.SessionId, WTS_INFO_CLASS.WTSUserName);
                    if (string.IsNullOrWhiteSpace(user)) continue;
                    var station = QuerySessionString(s.SessionId, WTS_INFO_CLASS.WTSWinStationName);
                    var score = s.State switch
                    {
                        WTS_CONNECTSTATE_CLASS.Active => 300,
                        WTS_CONNECTSTATE_CLASS.Connected => 200,
                        _ => 100,
                    };
                    // Prefer RDP/ICA over plain console when scores tie on state.
                    if (!string.IsNullOrEmpty(station) && station.StartsWith("RDP", StringComparison.OrdinalIgnoreCase))
                        score += 10;
                    if (score > bestScore)
                    {
                        bestScore = score;
                        bestId = (uint)s.SessionId;
                        bestLabel = $"{s.State}:{station}:sid={s.SessionId}:{user}";
                    }
                }
            }
            finally { WTSFreeMemory(pInfo); }
        }

        if (bestScore >= 0)
        {
            sessionId = bestId;
            note = bestLabel;
            return true;
        }

        var consoleId = WTSGetActiveConsoleSessionId();
        if (consoleId != 0 && consoleId != 0xFFFFFFFF)
        {
            sessionId = consoleId;
            note = "console_fallback:sid=" + consoleId;
            return true;
        }
        return false;
    }

    private static string QuerySessionString(int id, WTS_INFO_CLASS info)
    {
        if (!WTSQuerySessionInformation(IntPtr.Zero, id, info, out var buf, out _) || buf == IntPtr.Zero)
            return "";
        try { return Marshal.PtrToStringUni(buf)?.Trim() ?? ""; }
        finally { WTSFreeMemory(buf); }
    }

    private bool LaunchCurrent(string helperExe, int fps, int quality, int maxWidth, out string error)
    {
        error = "";
        try
        {
            _proc = Process.Start(new ProcessStartInfo
            {
                FileName = helperExe,
                Arguments = $"--pipe {_pipeName} --fps {fps} --quality {quality} --max-width {maxWidth}",
                UseShellExecute = false,
                CreateNoWindow = true,
                WorkingDirectory = Path.GetDirectoryName(helperExe) ?? "",
            });
            if (_proc == null) { error = "Process.Start failed"; return false; }
            Note = "helper_current_session";
            return true;
        }
        catch (Exception ex) { error = ex.Message; return false; }
    }

    private void WriteMsg(byte type, byte[] payload)
    {
        lock (_writeGate)
        {
            if (_pipe == null || !_pipe.IsConnected) return;
            Span<byte> hdr = stackalloc byte[9];
            BitConverter.TryWriteBytes(hdr[..4], Magic);
            hdr[4] = type;
            BitConverter.TryWriteBytes(hdr[5..], payload.Length);
            _pipe.Write(hdr);
            if (payload.Length > 0) _pipe.Write(payload);
            _pipe.Flush();
        }
    }

    private (byte type, byte[] payload) ReadMsg()
    {
        if (_pipe == null) throw new InvalidOperationException("no pipe");
        Span<byte> hdr = stackalloc byte[9];
        ReadExact(_pipe, hdr);
        if (BitConverter.ToUInt32(hdr) != Magic) throw new InvalidDataException("bad magic");
        var type = hdr[4];
        var len = BitConverter.ToInt32(hdr[5..]);
        if (len < 0 || len > 4_000_000) throw new InvalidDataException("bad len");
        var payload = len == 0 ? Array.Empty<byte>() : new byte[len];
        if (len > 0) ReadExact(_pipe, payload);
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

    [DllImport("kernel32.dll")] private static extern uint WTSGetActiveConsoleSessionId();
    [DllImport("wtsapi32.dll", SetLastError = true)] private static extern bool WTSQueryUserToken(uint sessionId, out IntPtr token);
    [DllImport("wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSEnumerateSessions(IntPtr hServer, int reserved, int version, out IntPtr ppSessionInfo, out int pCount);
    [DllImport("wtsapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool WTSQuerySessionInformation(IntPtr hServer, int sessionId, WTS_INFO_CLASS wtsInfoClass, out IntPtr ppBuffer, out int pBytesReturned);
    [DllImport("wtsapi32.dll")] private static extern void WTSFreeMemory(IntPtr memory);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool DuplicateTokenEx(IntPtr hExistingToken, uint dwDesiredAccess, IntPtr lpTokenAttributes, int ImpersonationLevel, int TokenType, out IntPtr phNewToken);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CreateProcessAsUser(IntPtr hToken, string? lpApplicationName, StringBuilder lpCommandLine,
        IntPtr lpProcessAttributes, IntPtr lpThreadAttributes, bool bInheritHandles, uint dwCreationFlags,
        IntPtr lpEnvironment, string? lpCurrentDirectory, ref STARTUPINFO lpStartupInfo, out PROCESS_INFORMATION lpProcessInformation);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool CloseHandle(IntPtr h);

    private enum WTS_CONNECTSTATE_CLASS
    {
        Active, Connected, ConnectQuery, Shadow, Disconnected, Idle, Listen, Reset, Down, Init
    }
    private enum WTS_INFO_CLASS { WTSUserName = 5, WTSWinStationName = 6 }
    [StructLayout(LayoutKind.Sequential)]
    private struct WTS_SESSION_INFO
    {
        public int SessionId;
        public IntPtr pWinStationName;
        public WTS_CONNECTSTATE_CLASS State;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct STARTUPINFO
    {
        public int cb;
        public string? lpReserved, lpDesktop, lpTitle;
        public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public short wShowWindow, cbReserved2;
        public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_INFORMATION
    {
        public IntPtr hProcess, hThread;
        public int dwProcessId, dwThreadId;
    }
}
