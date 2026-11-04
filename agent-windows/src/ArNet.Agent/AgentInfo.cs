using System.Reflection;

namespace ArNet.Agent;

internal static class AgentInfo
{
    public const string ServiceName = "ArNetAgent";

    public static string Version { get; } =
        (typeof(AgentInfo).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "0.0.0")
        .Split('+')[0];
}
