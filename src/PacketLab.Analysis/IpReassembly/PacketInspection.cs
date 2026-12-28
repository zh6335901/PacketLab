using System.Collections.Immutable;
using PacketLab.Protocols;
using PacketLab.Protocols.Ethernet;
using PacketLab.Protocols.IP.IPv4;
using PacketLab.Protocols.IP.IPv6;
using PacketLab.Protocols.IP.Reassembly;

namespace PacketLab.Analysis.IpReassembly;

public sealed class PacketInspection : IDisposable
{
    private IpReassemblyAnalyzer? reassembly;
    private ulong clock;

    public void AdvanceTime(ulong? timestamp)
    {
        if (timestamp is not { } time)
            return;

        clock = Math.Max(clock, time);
        reassembly?.AdvanceTime(clock);
    }

    public ImmutableArray<IpReassemblyEvent> Expire(long recordNumber) => reassembly?.Expire(recordNumber) ?? [];

    public ImmutableArray<IpReassemblyEvent> AnalyzePacket(long recordNumber, ProtocolDecodeResult decoding) => decoding.Value switch
    {
        EthernetDecodeResult { Value: DecodedEthernet frame } => AnalyzeEthernet(recordNumber, frame),
        _ => []
    };

    public ImmutableArray<IpReassemblyEvent> Finish(IpReassemblyAnalysisReason reason) => reassembly?.Finish(reason) ?? [];

    public void Dispose() => reassembly?.Dispose();

    private ImmutableArray<IpReassemblyEvent> AnalyzeEthernet(long recordNumber, DecodedEthernet ethernet) => ethernet.Payload.Value switch
    {
        IPv4DecodeResult { Value: DecodedIPv4 { Payload.Value: IPv4FragmentPayload fragment } packet } =>
            GetReassembly().AddIPv4Fragment(recordNumber, ethernet.PayloadBytes, packet, fragment,
                new IpReassemblyScope(ethernet.Frame.Tags)),
        IPv6DecodeResult { Value: DecodedIPv6 packet } => AnalyzeIPv6(recordNumber, ethernet, packet),
        _ => []
    };

    private ImmutableArray<IpReassemblyEvent> AnalyzeIPv6(long recordNumber, DecodedEthernet ethernet, DecodedIPv6 packet)
    {
        var extension = packet.Extensions.FirstOrDefault(static header => header.Fragment is not null);

        return extension is { Fragment: { } fragment } && packet.Capture is IPv6Payload.KnownLength
            ? GetReassembly().AddIPv6Fragment(recordNumber, ethernet.PayloadBytes, packet, extension, fragment,
                new IpReassemblyScope(ethernet.Frame.Tags))
            : [];
    }

    private IpReassemblyAnalyzer GetReassembly() => reassembly ??= CreateReassemblyAt(clock);

    private static IpReassemblyAnalyzer CreateReassemblyAt(ulong timestamp)
    {
        var analyzer = new IpReassemblyAnalyzer(IpReassemblyAnalysisOptions.Default);
        analyzer.AdvanceTime(timestamp);

        return analyzer;
    }
}
