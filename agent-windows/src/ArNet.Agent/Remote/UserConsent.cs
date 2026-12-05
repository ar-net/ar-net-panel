using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace ArNet.Agent.Remote;

/// <summary>
/// Axence-like remote access consent: message box in the interactive user session (WTSSendMessage).
/// </summary>
[SupportedOSPlatform("windows")]
internal static class UserConsent
{
    private const int MbYesNo = 0x00000004;
    private const int MbIconQuestion = 0x00000020;
    private const int MbTopmost = 0x00040000;
    private const int MbSetForeground = 0x00010000;
    private const int IdYes = 6;
    private const int TimeoutSec = 60;

    /// <summary>
    /// Ask the console / active session user to allow remote desktop. Returns false on timeout or No.
    /// When no interactive session exists, returns true (kiosk / no user to ask).
    /// </summary>
    public static bool RequestRemoteDesktop(string? operatorHint, ILogger? log)
    {
        if (!OperatingSystem.IsWindows()) return true;

        var sessionId = WTSGetActiveConsoleSessionId();
        if (sessionId == 0xFFFFFFFF)
        {
            log?.LogInformation("Remote consent: no console session — allowing");
            return true;
        }

        var title = "Ar-Net — dostęp zdalny";
        var who = string.IsNullOrWhiteSpace(operatorHint) ? "operator panelu" : operatorHint.Trim();
        var message =
            $"Operator „{who}” chce połączyć się ze zdalnym pulpitem tego komputera.\n\n" +
            "Czy zezwalasz na połączenie?\n(Brak odpowiedzi w 60 s = odmowa.)";

        var ok = WTSSendMessage(
            IntPtr.Zero,
            sessionId,
            title,
            title.Length,
            message,
            message.Length,
            MbYesNo | MbIconQuestion | MbTopmost | MbSetForeground,
            TimeoutSec,
            out var response,
            true);

        if (!ok)
        {
            var err = Marshal.GetLastWin32Error();
            log?.LogWarning("Remote consent: WTSSendMessage failed win32={Err}", err);
            // Fail closed when we intended to ask but could not show UI.
            return false;
        }

        var allowed = response == IdYes;
        log?.LogInformation("Remote consent: session={Sid} response={Resp} allowed={Ok}", sessionId, response, allowed);
        return allowed;
    }

    [DllImport("kernel32.dll")]
    private static extern uint WTSGetActiveConsoleSessionId();

    [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool WTSSendMessage(
        IntPtr hServer,
        uint sessionId,
        string pTitle,
        int titleLength,
        string pMessage,
        int messageLength,
        int style,
        int timeout,
        out int pResponse,
        bool bWait);
}
