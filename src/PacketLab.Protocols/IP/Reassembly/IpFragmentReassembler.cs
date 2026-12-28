using System.Collections.Immutable;
using PacketLab.Protocols.IP.IPv4;
using PacketLab.Protocols.IP.IPv6;

namespace PacketLab.Protocols.IP.Reassembly;

public sealed class IpFragmentReassembler : IDisposable
{
    private readonly ReassemblyTable<IpDatagramKey> table;

    public IpFragmentReassembler(IpReassemblyOptions? options) => table = new(options ?? IpReassemblyOptions.Default);

    // The caller supplies IP bytes, without a link-layer header. IDs are local to this instance.
    public IpReassemblyUpdate? Process(ReadOnlyMemory<byte> ipPacket)
    {
        table.ThrowIfDisposed();
        var fragment = IpFragment.Extract(ipPacket);

        return fragment is null ? null : table.Add(fragment.Key, fragment);
    }

    public IpReassemblyUpdate AddIPv4Fragment(ReadOnlyMemory<byte> bytes, DecodedIPv4 packet,
        IPv4FragmentPayload fragment)
    {
        table.ThrowIfDisposed();
        var input = IpFragment.FromIPv4(bytes, packet, fragment);

        return table.Add(input.Key, input);
    }

    public IpReassemblyUpdate AddIPv6Fragment(ReadOnlyMemory<byte> bytes, DecodedIPv6 packet,
        IPv6ExtensionHeader extension, IPv6Fragment fragment)
    {
        table.ThrowIfDisposed();
        var input = IpFragment.FromIPv6(bytes, packet, extension, fragment);

        return table.Add(input.Key, input);
    }

    public void AdvanceTime(ulong nanoseconds) => table.AdvanceTime(nanoseconds);

    public ImmutableArray<IpReassemblyUpdate> Expire() => table.Expire();

    public IpReassemblyUpdate? Expire(long datagramId) => table.Expire(datagramId);

    public IpReassemblyUpdate? Discard(long datagramId) => table.Discard(datagramId);

    public long? FindDatagram(ReadOnlyMemory<byte> ipPacket)
    {
        table.ThrowIfDisposed();

        return IpFragment.Extract(ipPacket) is { IsAtomic: false } fragment ? table.FindDatagram(fragment.Key) : null;
    }

    public long? FindDatagram(DecodedIPv4 packet, IPv4FragmentPayload fragment) =>
        table.FindDatagram(IpDatagramKey.From(packet, fragment));

    public long? FindDatagram(DecodedIPv6 packet, IPv6Fragment fragment)
    {
        table.ThrowIfDisposed();

        return fragment.IsAtomic ? null : table.FindDatagram(IpDatagramKey.From(packet, fragment));
    }

    public bool IsRetained(long datagramId) => table.IsRetained(datagramId);

    public ImmutableArray<IpReassemblyUpdate> Finish() => table.Finish();

    public void Dispose() => table.Dispose();
}
