using PacketLab.Protocols.IP.IPv4;
using PacketLab.Protocols.IP.IPv6;

namespace PacketLab.Protocols.IP.Reassembly;

// IPv4 addresses are zero-extended. Version keeps the address families distinct.
public readonly record struct IpDatagramKey(int Version, IPv6Address Source, IPv6Address Destination,
    uint Identification, byte Protocol)
{
    internal static IpDatagramKey From(DecodedIPv4 packet, IPv4FragmentPayload fragment)
    {
        var source = ExtendAddress(packet.Packet.Header.Source);
        var destination = ExtendAddress(packet.Packet.Header.Destination);

        return new IpDatagramKey(4, source, destination, fragment.Identification, fragment.Protocol);
    }

    internal static IpDatagramKey From(DecodedIPv6 packet, IPv6Fragment fragment) =>
        new(6, packet.Header.Source, packet.Header.Destination, fragment.Identification, 0);

    private static IPv6Address ExtendAddress(IPv4Address address)
    {
        uint value = (uint)address.Octet0 << 24 | (uint)address.Octet1 << 16 | (uint)address.Octet2 << 8 | address.Octet3;

        return new IPv6Address(0, value);
    }
}
