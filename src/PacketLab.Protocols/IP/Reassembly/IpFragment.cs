using System.Buffers.Binary;
using PacketLab.Protocols.IP.IPv4;
using PacketLab.Protocols.IP.IPv6;

namespace PacketLab.Protocols.IP.Reassembly;

public sealed record IpFragment
{
    private IpFragment(IpDatagramKey key) => Key = key;

    public IpDatagramKey Key { get; }
    public bool IsAtomic { get; private init; }
    internal int Offset { get; private init; }
    internal bool More { get; private init; }
    internal byte NextHeader { get; private init; }
    internal uint DeclaredLength { get; private init; }
    internal ReadOnlyMemory<byte> Bytes { get; private init; }
    internal ReadOnlyMemory<byte> Prefix { get; private init; }
    internal IpReassemblyDiagnosticCode? InvalidReason { get; private init; }
    private int PreviousNextHeader { get; init; }

    internal static IpFragment? Extract(ReadOnlyMemory<byte> bytes)
    {
        if (bytes.IsEmpty)
            return null;

        return (bytes.Span[0] >> 4) switch
        {
            4 => ExtractIPv4(bytes),
            6 => ExtractIPv6(bytes),
            _ => null
        };
    }

    private static IpFragment? ExtractIPv4(ReadOnlyMemory<byte> bytes)
    {
        // Unfragmented IPv4 packets cannot enter reassembly; avoid decoding their transport payload again.
        if (bytes.Length >= 8 && (BinaryPrimitives.ReadUInt16BigEndian(bytes.Span[6..]) & 0x3fff) == 0)
            return null;
        if (DecodedIPv4.Decode(bytes) is not DecodedIPv4 packet || packet.Payload is not IPv4FragmentPayload payload)
            return null;

        return FromIPv4(bytes, packet, payload);
    }

    public static IpFragment FromIPv4(ReadOnlyMemory<byte> bytes, DecodedIPv4 packet, IPv4FragmentPayload payload)
    {
        var header = packet.Packet.Header;

        return new IpFragment(IpDatagramKey.From(packet, payload))
        {
            Offset = payload.Offset * 8,
            More = payload.MoreFragments,
            NextHeader = payload.Protocol,
            DeclaredLength = payload.DeclaredLength,
            Bytes = payload.Bytes,
            Prefix = bytes[..header.HeaderLength],
            InvalidReason = header.DontFragment || header.ReservedFlag ? IpReassemblyDiagnosticCode.InvalidIpv4Flags : null
        };
    }

    private static IpFragment? ExtractIPv6(ReadOnlyMemory<byte> bytes) =>
        DecodedIPv6.Decode(bytes) is DecodedIPv6 packet ? FromIPv6(bytes, packet) : null;

    public static IpFragment? FromIPv6(ReadOnlyMemory<byte> bytes, DecodedIPv6 packet)
    {
        var extension = packet.Extensions.FirstOrDefault(static x => x.Fragment is not null);

        return extension?.Fragment is { } header ? ExtractIPv6(bytes, packet, extension, header) : null;
    }

    public static IpFragment FromIPv6(ReadOnlyMemory<byte> bytes, DecodedIPv6 packet,
        IPv6ExtensionHeader extension, IPv6Fragment fragment) =>
        ExtractIPv6(bytes, packet, extension, fragment)
            ?? throw new ArgumentException("The fragment must have a known, valid payload length.", nameof(packet));

    private static IpFragment? ExtractIPv6(ReadOnlyMemory<byte> bytes, DecodedIPv6 packet,
        IPv6ExtensionHeader extension, IPv6Fragment header)
    {
        if (packet.Capture is not IPv6Payload.KnownLength capture)
            return null;

        var offset = extension.Offset + 8;
        var declared = (long)capture.DeclaredLength - (offset - 40);
        if (declared < 0)
            return null;

        var available = Math.Min((int)declared, Math.Max(0, bytes.Length - offset));
        var previous = packet.Extensions.LastOrDefault(x => x.Offset < extension.Offset);
        var fragment = new IpFragment(IpDatagramKey.From(packet, header))
        {
            Offset = header.OffsetBytes,
            More = header.MoreFragments,
            IsAtomic = header.IsAtomic,
            NextHeader = header.NextHeader,
            DeclaredLength = (uint)declared,
            Bytes = bytes.Slice(offset, available),
            Prefix = bytes[..extension.Offset],
            PreviousNextHeader = previous?.Offset ?? 6
        };

        if (packet.Diagnostics.Any(x => x.Code is not (IPv6DiagnosticCode.ReassemblyRequired or
                IPv6DiagnosticCode.PayloadTruncated or IPv6DiagnosticCode.FinalDestinationUnavailable or
                IPv6DiagnosticCode.SourceAddressUnavailable)))
            return fragment with { InvalidReason = IpReassemblyDiagnosticCode.InvalidIpv6ExtensionChain };
        if (header.Offset == 0 && fragment.Bytes.Length == declared && !fragment.FirstHeadersComplete())
            return fragment with { InvalidReason = IpReassemblyDiagnosticCode.MissingIpv6UpperLayerChain };

        return fragment;
    }

    private bool FirstHeadersComplete()
    {
        // Hop-by-Hop cannot follow the Fragment header.
        if (NextHeader == 0)
            return false;

        var packet = BuildPacket(Prefix, Bytes.Span, congestionExperienced: false);
        if (IPv6Parser.Parse(packet) is not IPv6Packet parsed)
            return false;
        if (parsed.Extensions.Headers.Any(x => x.Type == 44))
            return false;
        if (parsed.Extensions.Result is IPv6NoNextHeader)
            return true;
        if (parsed.Extensions.Result is not IPv6UpperLayer upper)
            return false;

        var bytes = upper.Bytes.Span;

        return upper.Protocol switch
        {
            6 => bytes.Length >= 20 && (bytes[12] >> 4) >= 5 && bytes.Length >= (bytes[12] >> 4) * 4,
            17 => bytes.Length >= 8,
            58 => bytes.Length >= 4,
            132 => bytes.Length >= 12,
            4 => bytes.Length >= 20 && (bytes[0] & 15) >= 5 && bytes.Length >= (bytes[0] & 15) * 4,
            41 => bytes.Length >= 40,
            _ => true
        };
    }

    internal ReassembledIpPacket Reassemble(ReadOnlyMemory<byte> prefix, ReadOnlySpan<byte> payload, bool congestionExperienced)
    {
        var bytes = BuildPacket(prefix, payload, congestionExperienced);

        return new(bytes, Key.Version == 4 ? DecodedIPv4.Decode(bytes) : DecodedIPv6.Decode(bytes));
    }

    private byte[] BuildPacket(ReadOnlyMemory<byte> prefix, ReadOnlySpan<byte> payload,
        bool congestionExperienced)
    {
        var bytes = new byte[prefix.Length + payload.Length];
        prefix.Span.CopyTo(bytes);
        payload.CopyTo(bytes.AsSpan(prefix.Length));
        var ip = bytes.AsSpan();
        if (Key.Version == 4)
        {
            if (congestionExperienced)
                ip[1] |= 3;
            BinaryPrimitives.WriteUInt16BigEndian(ip[2..], (ushort)ip.Length);
            BinaryPrimitives.WriteUInt16BigEndian(ip[6..], 0);
            BinaryPrimitives.WriteUInt16BigEndian(ip[10..], 0);
            uint sum = 0;
            for (var i = 0; i < prefix.Length; i += 2)
                sum += BinaryPrimitives.ReadUInt16BigEndian(ip[i..]);
            while (sum > 65535)
                sum = (sum & 65535) + (sum >> 16);
            BinaryPrimitives.WriteUInt16BigEndian(ip[10..], (ushort)~sum);
        }
        else
        {
            BinaryPrimitives.WriteUInt16BigEndian(ip[4..], (ushort)(ip.Length - 40));
            bytes[PreviousNextHeader] = NextHeader;
        }

        return bytes;
    }
}
