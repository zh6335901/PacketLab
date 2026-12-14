using PacketLab.Protocols.Arp;
using PacketLab.Protocols.IP.IPv4;
using PacketLab.Protocols.IP.IPv6;

namespace PacketLab.Protocols.Ethernet;

public union EthernetDecodeResult(DecodedEthernet, EthernetParseResult.IncompleteHeader,
    EthernetParseResult.VlanStop, EthernetParseResult.InvalidLengthOrType);

public union EthernetPayloadResult(ArpParseResult, IPv4DecodeResult, IPv6DecodeResult, UnsupportedEtherType, UndecodedLlc);

public sealed record UnsupportedEtherType(ushort EtherType, ReadOnlyMemory<byte> Bytes);

public sealed record DecodedEthernet
{
    public EthernetFrame Frame { get; }
    public LlcHeader? Llc { get; }
    public SnapHeader? Snap { get; }
    public EthernetPayloadResult Payload { get; }
    public int PayloadOffset => Frame.DataOffset + (Llc?.Bytes.Length ?? 0) + (Snap?.Bytes.Length ?? 0);
    public ReadOnlyMemory<byte> PayloadBytes => Frame.ClientData[(PayloadOffset - Frame.DataOffset)..];

    public LlcHeaderShortage? HeaderShortage => Payload.Value switch
    {
        UndecodedLlc { Reason: LlcOutcome.IncompleteLlc } => Shortage(0, Llc!.RequiredLength, Llc.Bytes.Length),
        UndecodedLlc { Reason: LlcOutcome.IncompleteSnap } => Shortage(Llc!.Bytes.Length, SnapHeader.Size, Snap!.Bytes.Length),
        _ => null
    };

    private LlcHeaderShortage Shortage(int relativeOffset, int required, int available) =>
        new(Frame.DataOffset + relativeOffset, required, available,
            Frame.LengthOrType - relativeOffset);

    private DecodedEthernet(EthernetFrame frame)
    {
        Frame = frame;
        var data = frame.ClientData;
        if (frame.EtherType is { } type)
            Payload = DecodeType(type, data);
        else if (frame.DeclaredLength == 0)
            Payload = new UndecodedLlc(LlcOutcome.Empty);
        else
        {
            Llc = new(data);
            if (Llc.IsSnap)
            {
                var afterLlc = data[Llc.Bytes.Length..];
                Snap = new(afterLlc[..Math.Min(SnapHeader.Size, afterLlc.Length)]);
            }
            Payload = DecodeLlc();
        }
    }

    private EthernetPayloadResult DecodeLlc()
    {
        if (Llc!.Bytes.Length < Llc.RequiredLength)
            return new UndecodedLlc(LlcOutcome.IncompleteLlc);
        if (Snap is null)
            return new UndecodedLlc(LlcOutcome.UnsupportedService);
        if (Snap.ProtocolId is not { } protocol)
            return new UndecodedLlc(LlcOutcome.IncompleteSnap);

        return Snap.Oui == 0 ? DecodeType(protocol, PayloadBytes) : new UndecodedLlc(LlcOutcome.UnsupportedOui);
    }

    private static EthernetPayloadResult DecodeType(ushort type, ReadOnlyMemory<byte> data) => type switch
    {
        0x0806 => ArpParser.Parse(data),
        0x0800 => DecodedIPv4.Decode(data),
        0x86dd => DecodedIPv6.Decode(data),
        _ => new UnsupportedEtherType(type, data)
    };

    public static EthernetDecodeResult Decode(ReadOnlyMemory<byte> data) => EthernetParser.Parse(data) switch
    {
        EthernetFrame frame => new DecodedEthernet(frame),
        EthernetParseResult.IncompleteHeader error => error,
        EthernetParseResult.VlanStop stop => stop,
        EthernetParseResult.InvalidLengthOrType error => error,
        null => throw new InvalidOperationException("Uninitialized Ethernet parse result.")
    };
}
