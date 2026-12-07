using Microsoft.Win32;
using System.Runtime.Versioning;
using System.Text.Json;

namespace ArNet.Agent.Commands;

/// <summary>HelpDesk registry read/write (limited roots and value sizes).</summary>
[SupportedOSPlatform("windows")]
public static class RegistryOps
{
    public static (bool ok, string msg, Dictionary<string, object?>? details) Read(JsonElement payload)
    {
        if (!TryParsePath(payload, out var hive, out var subKey, out var valueName, out var err))
            return (false, err, null);
        try
        {
            using var key = hive.OpenSubKey(subKey, writable: false);
            if (key is null)
                return (false, "key not found", null);
            if (string.IsNullOrEmpty(valueName))
            {
                var names = key.GetValueNames().Take(200).ToList();
                var vals = new Dictionary<string, object?>();
                foreach (var n in names)
                    vals[n] = FormatValue(key.GetValue(n), key.GetValueKind(n));
                return (true, $"listed {vals.Count} values", new Dictionary<string, object?>
                {
                    ["hive"] = hive.Name,
                    ["path"] = subKey,
                    ["values"] = vals,
                });
            }
            var v = key.GetValue(valueName);
            if (v is null)
                return (false, "value not found", null);
            return (true, "ok", new Dictionary<string, object?>
            {
                ["hive"] = hive.Name,
                ["path"] = subKey,
                ["name"] = valueName,
                ["kind"] = key.GetValueKind(valueName).ToString(),
                ["value"] = FormatValue(v, key.GetValueKind(valueName)),
            });
        }
        catch (Exception ex)
        {
            return (false, ex.Message, null);
        }
    }

    public static (bool ok, string msg) Write(JsonElement payload)
    {
        if (!TryParsePath(payload, out var hive, out var subKey, out var valueName, out var err))
            return (false, err);
        if (string.IsNullOrEmpty(valueName))
            return (false, "name required for write");
        if (IsProtectedPath(hive, subKey))
            return (false, "refusing to write protected path");
        var kind = RegistryValueKind.String;
        if (payload.TryGetProperty("kind", out var kEl))
        {
            var ks = (kEl.GetString() ?? "string").ToLowerInvariant();
            kind = ks switch
            {
                "dword" => RegistryValueKind.DWord,
                "qword" => RegistryValueKind.QWord,
                "expand" or "expandstring" => RegistryValueKind.ExpandString,
                "multi" or "multistring" => RegistryValueKind.MultiString,
                "binary" => RegistryValueKind.Binary,
                _ => RegistryValueKind.String,
            };
        }
        object? value = null;
        if (payload.TryGetProperty("value", out var vEl))
        {
            value = kind switch
            {
                RegistryValueKind.DWord => vEl.ValueKind == JsonValueKind.Number ? vEl.GetInt32() : int.TryParse(vEl.GetString(), out var i) ? i : 0,
                RegistryValueKind.QWord => vEl.ValueKind == JsonValueKind.Number ? vEl.GetInt64() : long.TryParse(vEl.GetString(), out var l) ? l : 0L,
                RegistryValueKind.MultiString => (vEl.GetString() ?? "").Split('\n', StringSplitOptions.RemoveEmptyEntries),
                _ => vEl.ToString(),
            };
            if (vEl.ValueKind == JsonValueKind.String && kind == RegistryValueKind.String)
                value = vEl.GetString() ?? "";
        }
        if (value is null)
            return (false, "value required");
        try
        {
            using var key = hive.CreateSubKey(subKey, writable: true);
            if (key is null)
                return (false, "cannot open key");
            key.SetValue(valueName, value, kind);
            return (true, $"wrote {hive.Name}\\{subKey}\\{valueName}");
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }
    }

    static bool TryParsePath(JsonElement payload, out RegistryKey hive, out string subKey, out string valueName, out string err)
    {
        hive = Registry.LocalMachine;
        subKey = "";
        valueName = "";
        err = "";
        if (payload.ValueKind != JsonValueKind.Object)
        {
            err = "payload required";
            return false;
        }
        var hiveName = payload.TryGetProperty("hive", out var h) ? (h.GetString() ?? "HKLM") : "HKLM";
        hive = hiveName.ToUpperInvariant() switch
        {
            "HKCU" or "HKEY_CURRENT_USER" => Registry.CurrentUser,
            "HKU" or "HKEY_USERS" => Registry.Users,
            "HKCR" or "HKEY_CLASSES_ROOT" => Registry.ClassesRoot,
            _ => Registry.LocalMachine,
        };
        subKey = payload.TryGetProperty("path", out var p) ? (p.GetString() ?? "").Trim().TrimStart('\\') : "";
        if (subKey.Length == 0)
        {
            err = "path required";
            return false;
        }
        if (subKey.Length > 512)
        {
            err = "path too long";
            return false;
        }
        valueName = payload.TryGetProperty("name", out var n) ? (n.GetString() ?? "") : "";
        return true;
    }

    static bool IsProtectedPath(RegistryKey hive, string subKey)
    {
        var p = subKey.Replace('/', '\\').ToLowerInvariant();
        if (hive == Registry.LocalMachine &&
            (p.StartsWith(@"system\currentcontrolset\control\lsa") ||
             p.StartsWith(@"sam\") ||
             p.StartsWith(@"security\")))
            return true;
        return false;
    }

    static object? FormatValue(object? v, RegistryValueKind kind) => kind switch
    {
        RegistryValueKind.MultiString when v is string[] arr => string.Join("\n", arr),
        RegistryValueKind.Binary when v is byte[] b => Convert.ToHexString(b.AsSpan(0, Math.Min(b.Length, 64))),
        _ => v?.ToString(),
    };
}
