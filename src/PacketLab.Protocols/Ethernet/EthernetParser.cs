using System.Buffers.Binary;
using System.Collections.Immutable;

namespace PacketLab.Protocols.Ethernet;

public readonly record struct MacAddress(byte Octet0, byte Octet1, byte Octet2, byte Octet3, byte Octet4, byte Octet5)
{
    internal static MacAddress Read(ReadOnlySpan<byte> bytes) =>
        new(bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]);

    public override string ToString() => $"{Octet0:X2}:{Octet1:X2}:{Octet2:X2}:{Octet3:X2}:{Octet4:X2}:{Octet5:X2}";
}

public enum VlanIdKind { Network, PriorityTag, Reserved }

public readonly record struct VlanTag(ushort Tpid, ushort Tci)
{
    public int Pcp => Tci >> 13;
    public bool Dei => (Tci & 0x1000) != 0;
    public int Vid => Tci & 0x0fff;
    public VlanIdKind VidKind => Vid switch { 0 => VlanIdKind.PriorityTag, 4095 => VlanIdKind.Reserved, _ => VlanIdKind.Network };
}

public abstract record EthernetHeader(MacAddress Destination, MacAddress Source, ImmutableArray<VlanTag> Tags)
{
    public int FieldOffset => 12 + 4 * Tags.Length;
}

public sealed record EthernetFrame : EthernetHeader
{
    private const ushort MaxLength = 1500;
    private const ushort MinEtherType = 1536;

    private EthernetFrame(MacAddress destination, MacAddress source, ImmutableArray<VlanTag> tags,
        ushort lengthOrType, ReadOnlyMemory<byte> remainingBytes) : base(destination, source, tags)
    {
        LengthOrType = lengthOrType;
        RemainingBytes = remainingBytes;
    }

    public ushort LengthOrType { get; }
    public ReadOnlyMemory<byte> RemainingBytes { get; }
    public ushort? EtherType => LengthOrType >= MinEtherType ? LengthOrType : null;
    public ushort? DeclaredLength => LengthOrType <= MaxLength ? LengthOrType : null;
    public int DataOffset => FieldOffset + 2;
    public ReadOnlyMemory<byte> ClientData => DeclaredLength is { } length
        ? RemainingBytes[..Math.Min(length, RemainingBytes.Length)] : RemainingBytes;
    public ReadOnlyMemory<byte> TrailingBytes => RemainingBytes[ClientData.Length..];
    public bool IsDataTruncated => DeclaredLength > RemainingBytes.Length;

    internal static EthernetParseResult Create(MacAddress destination, MacAddress source, ImmutableArray<VlanTag> tags,
        ushort lengthOrType, ReadOnlyMemory<byte> remainingBytes) =>
        lengthOrType is > MaxLength and < MinEtherType
            ? new EthernetParseResult.InvalidLengthOrType(lengthOrType, destination, source, tags, remainingBytes)
            : new EthernetFrame(destination, source, tags, lengthOrType, remainingBytes);
}

public enum VlanStopReason { IncompleteTci, IncompleteLengthOrType, TagLimit }

public union EthernetParseResult(EthernetFrame, EthernetParseResult.IncompleteHeader,
    EthernetParseResult.VlanStop, EthernetParseResult.InvalidLengthOrType)
{
    public sealed record IncompleteHeader(ReadOnlyMemory<byte> RemainingBytes)
    {
        public int CapturedLength => RemainingBytes.Length;
        public MacAddress? Destination => CapturedLength >= 6 ? MacAddress.Read(RemainingBytes.Span) : null;
        public MacAddress? Source => CapturedLength >= 12 ? MacAddress.Read(RemainingBytes.Span[6..]) : null;
    }

    public sealed record VlanStop(MacAddress Destination, MacAddress Source, ImmutableArray<VlanTag> Tags,
        VlanStopReason Reason, ushort? PendingTpid, int Offset, ReadOnlyMemory<byte> RemainingBytes)
        : EthernetHeader(Destination, Source, Tags)
    {
        public int? RequiredLength => Reason == VlanStopReason.TagLimit ? null : 2;
        public int AvailableLength => RemainingBytes.Length;
    }

    public sealed record InvalidLengthOrType(ushort Value, MacAddress Destination, MacAddress Source,
        ImmutableArray<VlanTag> Tags, ReadOnlyMemory<byte> RemainingBytes) : EthernetHeader(Destination, Source, Tags);
}

public static class EthernetParser
{
    public const int MaxTags = 32;

    public static EthernetParseResult Parse(ReadOnlyMemory<byte> data)
    {
        if (data.Length < 14)
            return new EthernetParseResult.IncompleteHeader(data);

        var bytes = data.Span;
        var destination = MacAddress.Read(bytes);
        var source = MacAddress.Read(bytes[6..]);
        var offset = 12;
        var field = BinaryPrimitives.ReadUInt16BigEndian(bytes[offset..]);
        ImmutableArray<VlanTag>.Builder? tags = null;
        while (field is 0x8100 or 0x88a8)
        {
            tags ??= ImmutableArray.CreateBuilder<VlanTag>();
            if (tags.Count == MaxTags)
                return new EthernetParseResult.VlanStop(destination, source, tags.ToImmutable(),
                    VlanStopReason.TagLimit, field, offset, data[offset..]);

            offset += 2;
            if (bytes.Length - offset < 2)
                return new EthernetParseResult.VlanStop(destination, source, tags.ToImmutable(),
                    VlanStopReason.IncompleteTci, field, offset, data[offset..]);

            var tci = BinaryPrimitives.ReadUInt16BigEndian(bytes[offset..]);
            tags.Add(new(field, tci));
            offset += 2;
            if (bytes.Length - offset < 2)
                return new EthernetParseResult.VlanStop(destination, source, tags.ToImmutable(),
                    VlanStopReason.IncompleteLengthOrType, null, offset, data[offset..]);

            field = BinaryPrimitives.ReadUInt16BigEndian(bytes[offset..]);
        }
        var chain = tags?.ToImmutable() ?? [];
        var remaining = data[(offset + 2)..];

        return EthernetFrame.Create(destination, source, chain, field, remaining);
    }
}
