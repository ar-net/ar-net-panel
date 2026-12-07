using System.Diagnostics;
using System.ServiceProcess;
using System.Text.Json;

namespace ArNet.Agent.Commands;

/// <summary>
/// Signed corrective actions from alert rules (Axence Alarmowanie light): restart a Windows service
/// or run a program. Commands arrive only via mTLS + cmdsign.
/// </summary>
internal static class CorrectiveActions
{
    public static (bool ok, string msg) RestartService(JsonElement payload) =>
        ControlService(WithAction(payload, "restart"));

    /// <summary>Axence Start/Stop/Pause/Resume Windows service.</summary>
    public static (bool ok, string msg) ControlService(JsonElement payload)
    {
        if (!OperatingSystem.IsWindows())
            return (false, "service_control is Windows-only");

        var name = payload.TryGetProperty("service", out var s) ? s.GetString()?.Trim() ?? "" : "";
        if (string.IsNullOrWhiteSpace(name))
            return (false, "payload.service required");

        if (name.Equals("ArNetAgent", StringComparison.OrdinalIgnoreCase)
            || name.Equals("Ar-Net Agent", StringComparison.OrdinalIgnoreCase))
            return (false, "refuse control of ArNetAgent via corrective action");

        var action = payload.TryGetProperty("action", out var a) ? (a.GetString() ?? "restart").Trim().ToLowerInvariant() : "restart";
        try
        {
            using var sc = new ServiceController(name);
            switch (action)
            {
                case "start":
                    if (sc.Status != ServiceControllerStatus.Running)
                    {
                        sc.Start();
                        sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(45));
                    }
                    return (true, $"service {name} started");
                case "stop":
                    if (sc.Status != ServiceControllerStatus.Stopped)
                    {
                        sc.Stop();
                        sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(45));
                    }
                    return (true, $"service {name} stopped");
                case "pause":
                    if (sc.CanPauseAndContinue && sc.Status == ServiceControllerStatus.Running)
                    {
                        sc.Pause();
                        sc.WaitForStatus(ServiceControllerStatus.Paused, TimeSpan.FromSeconds(45));
                    }
                    return (true, $"service {name} paused");
                case "continue":
                case "resume":
                    if (sc.CanPauseAndContinue && sc.Status == ServiceControllerStatus.Paused)
                    {
                        sc.Continue();
                        sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(45));
                    }
                    return (true, $"service {name} resumed");
                case "restart":
                default:
                    if (sc.Status != ServiceControllerStatus.Stopped
                        && sc.Status != ServiceControllerStatus.StopPending)
                    {
                        sc.Stop();
                        sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(45));
                    }
                    sc.Start();
                    sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(45));
                    return (true, $"service {name} restarted");
            }
        }
        catch (Exception ex)
        {
            return (false, "service_control: " + ex.Message);
        }
    }

    /// <summary>Axence Add entry to Windows Event Log.</summary>
    public static (bool ok, string msg) WriteEventLog(JsonElement payload)
    {
        if (!OperatingSystem.IsWindows())
            return (false, "write_event_log is Windows-only");
        var source = payload.TryGetProperty("source", out var s) ? (s.GetString() ?? "ArNetAgent").Trim() : "ArNetAgent";
        if (string.IsNullOrWhiteSpace(source)) source = "ArNetAgent";
        var logName = payload.TryGetProperty("log", out var l) ? (l.GetString() ?? "Application").Trim() : "Application";
        if (string.IsNullOrWhiteSpace(logName)) logName = "Application";
        var message = payload.TryGetProperty("message", out var m) ? (m.GetString() ?? "").Trim() : "";
        if (string.IsNullOrWhiteSpace(message))
            message = "Ar-Net alert corrective";
        var typeStr = payload.TryGetProperty("type", out var t) ? (t.GetString() ?? "Information").Trim() : "Information";
        var entryType = typeStr.ToLowerInvariant() switch
        {
            "error" => EventLogEntryType.Error,
            "warning" => EventLogEntryType.Warning,
            "success" or "successaudit" => EventLogEntryType.SuccessAudit,
            "failure" or "failureaudit" => EventLogEntryType.FailureAudit,
            _ => EventLogEntryType.Information,
        };
        var eventId = payload.TryGetProperty("event_id", out var eid) && eid.TryGetInt32(out var id)
            ? Math.Clamp(id, 0, 65535)
            : 1000;
        try
        {
            if (!EventLog.SourceExists(source))
            {
                try { EventLog.CreateEventSource(source, logName); }
                catch { /* may lack rights — try write anyway */ }
            }
            EventLog.WriteEntry(source, message, entryType, eventId);
            return (true, $"event written source={source} type={entryType} id={eventId}");
        }
        catch (Exception ex)
        {
            return (false, "write_event_log: " + ex.Message);
        }
    }

    private static JsonElement WithAction(JsonElement payload, string action)
    {
        using var stream = new MemoryStream();
        using (var w = new Utf8JsonWriter(stream))
        {
            w.WriteStartObject();
            w.WriteString("action", action);
            foreach (var p in payload.EnumerateObject())
            {
                if (p.NameEquals("action")) continue;
                p.WriteTo(w);
            }
            w.WriteEndObject();
        }
        using var doc = JsonDocument.Parse(stream.ToArray());
        return doc.RootElement.Clone();
    }

    public static (bool ok, string msg) RunCommand(JsonElement payload)
    {
        if (!OperatingSystem.IsWindows())
            return (false, "run_command is Windows-only");

        var path = payload.TryGetProperty("path", out var p) ? p.GetString()?.Trim() ?? "" : "";
        var args = payload.TryGetProperty("args", out var a) ? a.GetString() ?? "" : "";
        var timeoutSec = payload.TryGetProperty("timeout_sec", out var t) && t.TryGetInt32(out var ti)
            ? Math.Clamp(ti, 5, 600)
            : 120;

        if (string.IsNullOrWhiteSpace(path))
            return (false, "payload.path required");
        if (!File.Exists(path))
            return (false, "file not found: " + path);

        // Block obvious living-off-the-land shells unless explicitly allowed with allow_shell=true.
        var allowShell = payload.TryGetProperty("allow_shell", out var sh) && sh.ValueKind == JsonValueKind.True;
        var leaf = Path.GetFileName(path);
        if (!allowShell && IsShellBinary(leaf))
            return (false, "shell binaries require payload.allow_shell=true");

        try
        {
            using var proc = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = path,
                    Arguments = args,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                },
            };
            if (!proc.Start())
                return (false, "process failed to start");

            if (!proc.WaitForExit(timeoutSec * 1000))
            {
                try { proc.Kill(entireProcessTree: true); } catch { /* ignore */ }
                return (false, $"timeout after {timeoutSec}s");
            }

            var stdout = "";
            var stderr = "";
            try { stdout = proc.StandardOutput.ReadToEnd(); } catch { /* ignore */ }
            try { stderr = proc.StandardError.ReadToEnd(); } catch { /* ignore */ }
            var tail = (stdout + "\n" + stderr).Trim();
            if (tail.Length > 1500) tail = tail[^1500..];
            var ok = proc.ExitCode == 0;
            return (ok, $"exit={proc.ExitCode} {tail}".Trim());
        }
        catch (Exception ex)
        {
            return (false, "run_command: " + ex.Message);
        }
    }

    /// <summary>Axence shutdown/restart computer corrective action.</summary>
    public static (bool ok, string msg) PowerHost(JsonElement payload, bool reboot)
    {
        if (!OperatingSystem.IsWindows())
            return (false, "power host is Windows-only");
        var force = !payload.TryGetProperty("force", out var f) || f.ValueKind != JsonValueKind.False;
        var timeout = payload.TryGetProperty("timeout_sec", out var t) && t.TryGetInt32(out var ti)
            ? Math.Clamp(ti, 0, 600)
            : 30;
        var comment = payload.TryGetProperty("comment", out var c) ? (c.GetString() ?? "Ar-Net panel") : "Ar-Net panel";
        try
        {
            // shutdown.exe: /r reboot, /s shutdown; /t delay; /f force apps; /c comment
            var args = (reboot ? "/r" : "/s")
                       + $" /t {timeout}"
                       + (force ? " /f" : "")
                       + " /c \"" + comment.Replace("\"", "'") + "\"";
            using var proc = Process.Start(new ProcessStartInfo
            {
                FileName = Path.Combine(Environment.SystemDirectory, "shutdown.exe"),
                Arguments = args,
                UseShellExecute = false,
                CreateNoWindow = true,
            });
            return (true, (reboot ? "reboot" : "shutdown") + $" scheduled in {timeout}s");
        }
        catch (Exception ex)
        {
            return (false, "power: " + ex.Message);
        }
    }

    /// <summary>Axence remote console / script library: run cmd or PowerShell body.</summary>
    public static (bool ok, string msg) RunScript(JsonElement payload)
    {
        if (!OperatingSystem.IsWindows())
            return (false, "run_script is Windows-only");

        var engine = payload.TryGetProperty("engine", out var e) ? (e.GetString() ?? "cmd").Trim().ToLowerInvariant() : "cmd";
        var script = payload.TryGetProperty("script", out var s) ? s.GetString() ?? "" : "";
        if (string.IsNullOrWhiteSpace(script) && payload.TryGetProperty("body", out var b))
            script = b.GetString() ?? "";
        var timeoutSec = payload.TryGetProperty("timeout_sec", out var t) && t.TryGetInt32(out var ti)
            ? Math.Clamp(ti, 5, 600)
            : 120;
        if (string.IsNullOrWhiteSpace(script))
            return (false, "payload.script required");

        string fileName;
        string args;
        if (engine is "powershell" or "ps" or "pwsh")
        {
            fileName = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
            if (!File.Exists(fileName)) fileName = "powershell.exe";
            var encoded = Convert.ToBase64String(System.Text.Encoding.Unicode.GetBytes(script));
            args = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand " + encoded;
        }
        else
        {
            fileName = Path.Combine(Environment.SystemDirectory, "cmd.exe");
            args = "/c " + script;
        }

        try
        {
            using var proc = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = fileName,
                    Arguments = args,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                },
            };
            if (!proc.Start())
                return (false, "process failed to start");
            if (!proc.WaitForExit(timeoutSec * 1000))
            {
                try { proc.Kill(entireProcessTree: true); } catch { /* ignore */ }
                return (false, $"timeout after {timeoutSec}s");
            }
            var stdout = "";
            var stderr = "";
            try { stdout = proc.StandardOutput.ReadToEnd(); } catch { /* ignore */ }
            try { stderr = proc.StandardError.ReadToEnd(); } catch { /* ignore */ }
            var tail = (stdout + "\n" + stderr).Trim();
            if (tail.Length > 8000) tail = tail[^8000..];
            var ok = proc.ExitCode == 0;
            return (ok, $"exit={proc.ExitCode}\n{tail}".Trim());
        }
        catch (Exception ex)
        {
            return (false, "run_script: " + ex.Message);
        }
    }

    private static bool IsShellBinary(string leaf) =>
        leaf.Equals("cmd.exe", StringComparison.OrdinalIgnoreCase)
        || leaf.Equals("powershell.exe", StringComparison.OrdinalIgnoreCase)
        || leaf.Equals("pwsh.exe", StringComparison.OrdinalIgnoreCase)
        || leaf.Equals("wscript.exe", StringComparison.OrdinalIgnoreCase)
        || leaf.Equals("cscript.exe", StringComparison.OrdinalIgnoreCase)
        || leaf.Equals("mshta.exe", StringComparison.OrdinalIgnoreCase);
}
