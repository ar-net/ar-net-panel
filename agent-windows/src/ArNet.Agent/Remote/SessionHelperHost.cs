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
        // When nobody is logged on, still target the active console (login / Winlogon desktop).
        if (!TryResolveInteractiveSession(out var sessionId, out var sessNote))
        {
            error = "brak aktywnej sesji konsoli/RDP";
            return false;
        }
        Note = "helper_session:" + sessNote;
        var cmd = $"\"{helperExe}\" --pipe {_pipeName} --fps {fps} --quality {quality} --max-width {maxWidth}";
        var workDir = Path.GetDirectoryName(helperExe);

        if (WTSQueryUserToken(sessionId, out var userToken) && userToken != IntPtr.Zero)
        {
            try
            {
                if (LaunchAsToken(userToken, cmd, workDir, preferUserEnv: true, out error))
                    return true;
            }
            finally { CloseHandle(userToken); }
        }

        // No logged-on user (login screen) or token query failed — inject SYSTEM into that session.
        if (LaunchAsSystemInSession(sessionId, cmd, workDir, out error))
            return true;

        // Last resort only when already interactive (dev / non-service).
        var fallback = error;
        if (LaunchCurrent(helperExe, fps, quality, maxWidth, out error))
            return true;
        error = fallback + "; " + error;
        return false;
    }

    /// <summary>
    /// CreateProcessAsUser with an existing primary-capable token (user or SYSTEM).
    /// </summary>
    private bool LaunchAsToken(IntPtr token, string cmd, string? workDir, bool preferUserEnv, out string error)
    {
        error = "";
        if (!DuplicateTokenEx(token, 0x10000000, IntPtr.Zero, 2, 1, out var primary) || primary == IntPtr.Zero)
        {
            error = "DuplicateTokenEx failed win32=" + Marshal.GetLastWin32Error();
            return false;
        }
        try
        {
            return CreateHelperProcess(primary, cmd, workDir, preferUserEnv, out error);
        }
        finally { CloseHandle(primary); }
    }

    /// <summary>
    /// When the console shows the login screen there is no user token — duplicate the service
    /// SYSTEM token, assign the target session id, and start the helper on WinSta0.
    /// </summary>
    private bool LaunchAsSystemInSession(uint sessionId, string cmd, string? workDir, out string error)
    {
        error = "";
        if (!OpenProcessToken(GetCurrentProcess(),
                TokenDuplicate | TokenQuery | TokenAssignPrimary | TokenAdjustDefault | TokenAdjustSessionId,
                out var procToken) || procToken == IntPtr.Zero)
        {
            error = "OpenProcessToken failed win32=" + Marshal.GetLastWin32Error();
            return false;
        }
        try
        {
            if (!DuplicateTokenEx(procToken, 0x10000000, IntPtr.Zero, 2, 1, out var primary) || primary == IntPtr.Zero)
            {
                error = "DuplicateTokenEx(SYSTEM) failed win32=" + Marshal.GetLastWin32Error();
                return false;
            }
            try
            {
                var sid = sessionId;
                if (!SetTokenInformation(primary, TokenSessionIdClass, ref sid, sizeof(uint)))
                {
                    error = "SetTokenInformation(TokenSessionId) failed win32=" + Marshal.GetLastWin32Error() + " session=" + sessionId;
                    return false;
                }
                Note += ";system_in_session";
                return CreateHelperProcess(primary, cmd, workDir, preferUserEnv: false, out error);
            }
            finally { CloseHandle(primary); }
        }
        finally { CloseHandle(procToken); }
    }

    private bool CreateHelperProcess(IntPtr primary, string cmd, string? workDir, bool preferUserEnv, out string error)
    {
        error = "";
        // No logged-on user → start on Winlogon (login/lock UI). Otherwise Default, then Winlogon.
        string[] desktops = preferUserEnv
            ? ["winsta0\\default", "winsta0\\Winlogon"]
            : ["winsta0\\Winlogon", "winsta0\\default"];
        var env = IntPtr.Zero;
        if (preferUserEnv)
            _ = CreateEnvironmentBlock(out env, primary, false);
        try
        {
            const uint createUnicodeEnv = 0x00000400;
            var flags = preferUserEnv && env != IntPtr.Zero ? createUnicodeEnv : 0u;
            var lastErr = 0;
            foreach (var desk in desktops)
            {
                var si = new STARTUPINFO { cb = Marshal.SizeOf<STARTUPINFO>(), lpDesktop = desk };
                if (CreateProcessAsUser(primary, null, new StringBuilder(cmd), IntPtr.Zero, IntPtr.Zero, false,
                        flags, env, workDir, ref si, out var pi))
                {
                    Note += ";desk=" + desk;
                    CloseHandle(pi.hThread);
                    _proc = Process.GetProcessById(pi.dwProcessId);
                    CloseHandle(pi.hProcess);
                    return true;
                }
                lastErr = Marshal.GetLastWin32Error();
            }
            error = "CreateProcessAsUser failed: " + lastErr;
            return false;
        }
        finally
        {
            if (env != IntPtr.Zero) DestroyEnvironmentBlock(env);
        }
    }

    /// <summary>
    /// Session pick order:
    /// 1) Active/Connected logged-on user (live desktop),
    /// 2) Console session (login screen when nobody is interactively present),
    /// 3) Disconnected logged-on user,
    /// 4) Any other empty interactive session.
    /// Skips session 0 (services).
    /// </summary>
    private static bool TryResolveInteractiveSession(out uint sessionId, out string note)
    {
        sessionId = 0;
        note = "";
        uint bestActiveUserId = 0, bestDiscUserId = 0, bestEmptyId = 0;
        var bestActiveUserScore = -1;
        var bestDiscUserScore = -1;
        var bestEmptyScore = -1;
        string bestActiveUserLabel = "", bestDiscUserLabel = "", bestEmptyLabel = "";

        if (WTSEnumerateSessions(IntPtr.Zero, 0, 1, out var pInfo, out var count) && pInfo != IntPtr.Zero)
        {
            try
            {
                var size = Marshal.SizeOf<WTS_SESSION_INFO>();
                for (var i = 0; i < count; i++)
                {
                    var s = Marshal.PtrToStructure<WTS_SESSION_INFO>(IntPtr.Add(pInfo, i * size));
                    if (s.SessionId <= 0) continue; // skip Session 0
                    if (s.State is not (WTS_CONNECTSTATE_CLASS.Active or WTS_CONNECTSTATE_CLASS.Connected
                        or WTS_CONNECTSTATE_CLASS.Disconnected or WTS_CONNECTSTATE_CLASS.Idle))
                        continue;
                    var user = QuerySessionString(s.SessionId, WTS_INFO_CLASS.WTSUserName);
                    var station = QuerySessionString(s.SessionId, WTS_INFO_CLASS.WTSWinStationName);
                    var score = s.State switch
                    {
                        WTS_CONNECTSTATE_CLASS.Active => 300,
                        WTS_CONNECTSTATE_CLASS.Connected => 200,
                        WTS_CONNECTSTATE_CLASS.Idle => 150,
                        _ => 100, // Disconnected
                    };
                    if (!string.IsNullOrEmpty(station) && station.StartsWith("RDP", StringComparison.OrdinalIgnoreCase))
                        score += 10;
                    if (!string.IsNullOrEmpty(station) && station.StartsWith("Console", StringComparison.OrdinalIgnoreCase))
                        score += 5;
                    var label = $"{s.State}:{station}:sid={s.SessionId}:{(string.IsNullOrWhiteSpace(user) ? "(login)" : user)}";
                    if (!string.IsNullOrWhiteSpace(user))
                    {
                        if (s.State is WTS_CONNECTSTATE_CLASS.Active or WTS_CONNECTSTATE_CLASS.Connected)
                        {
                            if (score > bestActiveUserScore)
                            {
                                bestActiveUserScore = score;
                                bestActiveUserId = (uint)s.SessionId;
                                bestActiveUserLabel = label;
                            }
                        }
                        else if (score > bestDiscUserScore)
                        {
                            bestDiscUserScore = score;
                            bestDiscUserId = (uint)s.SessionId;
                            bestDiscUserLabel = label;
                        }
                    }
                    else if (s.State is WTS_CONNECTSTATE_CLASS.Active or WTS_CONNECTSTATE_CLASS.Connected
                             or WTS_CONNECTSTATE_CLASS.Idle)
                    {
                        if (score > bestEmptyScore)
                        {
                            bestEmptyScore = score;
                            bestEmptyId = (uint)s.SessionId;
                            bestEmptyLabel = label;
                        }
                    }
                }
            }
            finally { WTSFreeMemory(pInfo); }
        }

        // Live operator session first.
        if (bestActiveUserScore >= 0)
        {
            sessionId = bestActiveUserId;
            note = bestActiveUserLabel;
            return true;
        }

        // Nobody interactively present → console/login screen (not a stale disconnected RDP).
        var consoleId = WTSGetActiveConsoleSessionId();
        if (consoleId != 0 && consoleId != 0xFFFFFFFF)
        {
            sessionId = consoleId;
            note = bestEmptyScore >= 0 && bestEmptyId == consoleId
                ? bestEmptyLabel
                : "console_login:sid=" + consoleId;
            return true;
        }
        if (bestEmptyScore >= 0)
        {
            sessionId = bestEmptyId;
            note = bestEmptyLabel;
            return true;
        }
        if (bestDiscUserScore >= 0)
        {
            sessionId = bestDiscUserId;
            note = bestDiscUserLabel;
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

    private const uint TokenAssignPrimary = 0x0001;
    private const uint TokenDuplicate = 0x0002;
    private const uint TokenQuery = 0x0008;
    private const uint TokenAdjustDefault = 0x0080;
    private const uint TokenAdjustSessionId = 0x0100;
    private const int TokenSessionIdClass = 12;

    [DllImport("kernel32.dll")] private static extern uint WTSGetActiveConsoleSessionId();
    [DllImport("kernel32.dll")] private static extern IntPtr GetCurrentProcess();
    [DllImport("wtsapi32.dll", SetLastError = true)] private static extern bool WTSQueryUserToken(uint sessionId, out IntPtr token);
    [DllImport("wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSEnumerateSessions(IntPtr hServer, int reserved, int version, out IntPtr ppSessionInfo, out int pCount);
    [DllImport("wtsapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool WTSQuerySessionInformation(IntPtr hServer, int sessionId, WTS_INFO_CLASS wtsInfoClass, out IntPtr ppBuffer, out int pBytesReturned);
    [DllImport("wtsapi32.dll")] private static extern void WTSFreeMemory(IntPtr memory);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr processHandle, uint desiredAccess, out IntPtr tokenHandle);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool SetTokenInformation(IntPtr tokenHandle, int tokenInformationClass, ref uint tokenInformation, int tokenInformationLength);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool DuplicateTokenEx(IntPtr hExistingToken, uint dwDesiredAccess, IntPtr lpTokenAttributes, int ImpersonationLevel, int TokenType, out IntPtr phNewToken);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CreateProcessAsUser(IntPtr hToken, string? lpApplicationName, StringBuilder lpCommandLine,
        IntPtr lpProcessAttributes, IntPtr lpThreadAttributes, bool bInheritHandles, uint dwCreationFlags,
        IntPtr lpEnvironment, string? lpCurrentDirectory, ref STARTUPINFO lpStartupInfo, out PROCESS_INFORMATION lpProcessInformation);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool CloseHandle(IntPtr h);
    [DllImport("userenv.dll", SetLastError = true)] private static extern bool CreateEnvironmentBlock(out IntPtr lpEnvironment, IntPtr hToken, bool bInherit);
    [DllImport("userenv.dll", SetLastError = true)] private static extern bool DestroyEnvironmentBlock(IntPtr lpEnvironment);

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
