using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Windows.Automation;

namespace ArNet.Agent.Activity;

/// <summary>
/// Best-effort foreground browser tab via UI Automation (Windows only).
/// Reads the top-level window title; for Chromium-based Chrome/Edge tries the address bar ValuePattern.
/// </summary>
[SupportedOSPlatform("windows")]
public static class UiaActiveTabSampler
{
    public sealed record Sample(string Title, string Url, string Host);

    public static Sample? TrySample()
    {
        if (!OperatingSystem.IsWindows()) return null;
        try
        {
            var hwnd = GetForegroundWindow();
            if (hwnd == IntPtr.Zero) return null;

            var title = WindowText(hwnd);
            if (string.IsNullOrWhiteSpace(title)) return null;

            GetWindowThreadProcessId(hwnd, out var pid);
            var procName = "";
            try
            {
                using var p = Process.GetProcessById((int)pid);
                procName = (p.ProcessName ?? "").Trim();
            }
            catch { /* process exited */ }

            var url = "";
            if (IsChromiumBrowser(procName))
                url = TryChromiumAddressBar(hwnd);

            if (string.IsNullOrWhiteSpace(url))
                url = UrlFromWindowTitle(title);

            var host = HostFromUrl(url);
            if (string.IsNullOrWhiteSpace(host) && !string.IsNullOrWhiteSpace(url))
                host = HostFromUrl(NormalizeBareHost(url));

            return new Sample(
                Trunc(title, 500),
                Trunc(url, 2000),
                Trunc(host, 253));
        }
        catch
        {
            return null;
        }
    }

    private static bool IsChromiumBrowser(string processName)
    {
        if (string.IsNullOrEmpty(processName)) return false;
        return processName.Equals("chrome", StringComparison.OrdinalIgnoreCase)
            || processName.Equals("msedge", StringComparison.OrdinalIgnoreCase)
            || processName.Equals("brave", StringComparison.OrdinalIgnoreCase)
            || processName.Equals("vivaldi", StringComparison.OrdinalIgnoreCase);
    }

    private static string TryChromiumAddressBar(IntPtr hwnd)
    {
        try
        {
            var root = AutomationElement.FromHandle(hwnd);
            if (root is null) return "";

            // Chromium omnibox: edit control named like "Address and search bar".
            var edit = new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Edit);
            var named = new AndCondition(edit, new PropertyCondition(
                AutomationElement.NameProperty,
                "Address and search bar",
                PropertyConditionFlags.IgnoreCase));
            var candidates = root.FindAll(TreeScope.Descendants, named);
            if (candidates.Count == 0)
                candidates = root.FindAll(TreeScope.Descendants, edit);

            foreach (AutomationElement el in candidates)
            {
                if (!el.TryGetCurrentPattern(ValuePattern.Pattern, out var pat) || pat is not ValuePattern vp)
                    continue;
                var v = (vp.Current.Value ?? "").Trim();
                if (LooksLikeUrl(v)) return v;
            }
        }
        catch { /* UIA denied or HWND gone */ }
        return "";
    }

    private static string UrlFromWindowTitle(string title)
    {
        // Title-only fallback when omnibox value is unavailable.
        var dash = title.LastIndexOf(" - ", StringComparison.Ordinal);
        if (dash > 0)
        {
            var page = title[..dash].Trim();
            if (page.Length >= 3) return "";
        }
        return "";
    }

    private static bool LooksLikeUrl(string v) =>
        v.StartsWith("http://", StringComparison.OrdinalIgnoreCase)
        || v.StartsWith("https://", StringComparison.OrdinalIgnoreCase)
        || (v.Contains('.') && !v.Contains(' ') && v.Length >= 4);

    private static string HostFromUrl(string url)
    {
        if (string.IsNullOrWhiteSpace(url)) return "";
        var u = url.Trim();
        if (!u.Contains("://", StringComparison.Ordinal))
            u = "https://" + u.TrimStart('/');
        if (!Uri.TryCreate(u, UriKind.Absolute, out var uri)) return "";
        return (uri.Host ?? "").Trim().ToLowerInvariant();
    }

    private static string NormalizeBareHost(string url) => url;

    private static string WindowText(IntPtr hwnd)
    {
        var len = GetWindowTextLength(hwnd);
        if (len <= 0) return "";
        var sb = new char[len + 1];
        _ = GetWindowText(hwnd, sb, sb.Length);
        return new string(sb).Trim('\0').Trim();
    }

    private static string Trunc(string s, int n)
    {
        s = (s ?? "").Trim();
        return s.Length <= n ? s : s[..n];
    }

    [DllImport("user32.dll")]
    private static extern IntPtr GetForegroundWindow();

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetWindowText(IntPtr hWnd, char[] lpString, int nMaxCount);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetWindowTextLength(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint processId);
}