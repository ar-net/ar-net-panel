using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace ArNet.Agent.Activity;

/// <summary>Picks the primary LAN IPv4 for Axence-style WWW block substitution (hosts → host IP, not loopback).</summary>
internal static class BlockSinkhole
{
    /// <summary>Best LAN IPv4 for hosts sinkhole + HTTP block page bind; loopback only if no usable NIC.</summary>
    public static string ResolveIpv4()
    {
        var candidates = new List<(int rank, IPAddress addr)>();
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up) continue;
            if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel) continue;

            var rank = NicRank(nic.NetworkInterfaceType);
            foreach (var ua in nic.GetIPProperties().UnicastAddresses)
            {
                if (ua.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                var ip = ua.Address;
                if (IPAddress.IsLoopback(ip)) continue;
                var b = ip.GetAddressBytes();
                if (b.Length != 4) continue;
                // APIPA
                if (b[0] == 169 && b[1] == 254) continue;
                candidates.Add((rank, ip));
            }
        }

        if (candidates.Count == 0)
            return "127.0.0.1";

        candidates.Sort((a, b) => a.rank.CompareTo(b.rank));
        return candidates[0].addr.ToString();
    }

    private static int NicRank(NetworkInterfaceType t) => t switch
    {
        NetworkInterfaceType.Ethernet or NetworkInterfaceType.GigabitEthernet
            or NetworkInterfaceType.FastEthernetT or NetworkInterfaceType.FastEthernetFx => 0,
        NetworkInterfaceType.Wireless80211 => 1,
        _ => 2,
    };
}