using System.Text.Json;
using System.Text.Json.Nodes;

namespace ArNet.Agent.Configuration;

/// <summary>Flat JSON key/value config file (agent.json).</summary>
internal static class FileConfig
{
    public static Dictionary<string, string> Read(string path)
    {
        var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            if (!File.Exists(path)) return d;
            if (JsonNode.Parse(File.ReadAllText(path)) is JsonObject o)
                foreach (var (k, v) in o)
                    if (v is JsonValue jv) d[k] = jv.ToString();
        }
        catch (Exception) { }
        return d;
    }

    public static void Remove(string path, string key)
    {
        try
        {
            if (!File.Exists(path)) return;
            if (JsonNode.Parse(File.ReadAllText(path)) is not JsonObject o || !o.Remove(key)) return;
            var tmp = path + ".tmp";
            File.WriteAllText(tmp, o.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
            File.Move(tmp, path, overwrite: true);
        }
        catch (Exception) { }
    }
}
