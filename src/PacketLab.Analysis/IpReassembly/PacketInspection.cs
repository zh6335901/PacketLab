using System.Collections.Immutable;
using PacketLab.Protocols;
using PacketLab.Protocols.Ethernet;
using PacketLab.Protocols.IP.IPv4;
using PacketLab.Protocols.IP.IPv6;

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

    private ImmutableArray<IpReassemblyEvent> AnalyzeEthernet(long recordNumber, DecodedEthernet frame) => frame.Payload.Value switch
    {
        IPv4DecodeResult { Value: DecodedIPv4 { Payload.Value: IPv4FragmentPayload fragment } packet } =>
            GetReassembly().AddIPv4Fragment(recordNumber, frame.PayloadBytes, packet, fragment, VlanScope(frame)),
        IPv6DecodeResult { Value: DecodedIPv6 packet } => AnalyzeIPv6(recordNumber, frame, packet),
        _ => []
    };

    private ImmutableArray<IpReassemblyEvent> AnalyzeIPv6(long recordNumber, DecodedEthernet frame, DecodedIPv6 packet)
    {
        var extension = packet.Extensions.FirstOrDefault(static header => header.Fragment is not null);

        return extension is { Fragment: { } fragment } && packet.Capture is IPv6Payload.KnownLength
            ? GetReassembly().AddIPv6Fragment(recordNumber, frame.PayloadBytes, packet, extension, fragment, VlanScope(frame))
            : [];
    }

    // One code unit per tag preserves order and identity while ignoring per-packet PCP and DEI.
    private static string VlanScope(DecodedEthernet frame) =>
        string.Create(frame.Frame.Tags.Length, frame.Frame.Tags, static (scope, tags) =>
        {
            for (var i = 0; i < tags.Length; i++)
            {
                var tag = tags[i];
                var kind = tag.Tpid == 0x88a8 ? 0x1000 : 0;
                scope[i] = (char)(kind | tag.Vid);
            }
        });

    private IpReassemblyAnalyzer GetReassembly() => reassembly ??= CreateReassemblyAt(clock);

    private static IpReassemblyAnalyzer CreateReassemblyAt(ulong timestamp)
    {
        var analyzer = new IpReassemblyAnalyzer(IpReassemblyAnalysisOptions.Default);
        analyzer.AdvanceTime(timestamp);

        return analyzer;
    }
}
