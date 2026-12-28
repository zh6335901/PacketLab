using System.Collections.Immutable;
using PacketLab.Protocols;
using PacketLab.Protocols.Ethernet;
using PacketLab.Protocols.IP.IPv4;
using PacketLab.Protocols.IP.IPv6;
using PacketLab.Protocols.IP.Reassembly;

namespace PacketLab.Analysis.IpReassembly;

public sealed class PacketInspection : IDisposable
{
    private readonly IpReassemblyAnalysisOptions options;
    private IpReassemblyAnalyzer? reassembly;
    private ulong clock;

    public PacketInspection() : this(IpReassemblyAnalysisOptions.Default) { }

    public PacketInspection(IpReassemblyAnalysisOptions options) =>
        this.options = options ?? throw new ArgumentNullException(nameof(options));

    public void AdvanceTime(ulong? timestamp)
    {
        if (timestamp is not { } time)
            return;

        clock = Math.Max(clock, time);
        reassembly?.AdvanceTime(clock);
    }

    public ImmutableArray<IpReassemblyEvent> Expire(long recordNumber) => reassembly?.Expire(recordNumber) ?? [];

    public ImmutableArray<IpReassemblyEvent> AnalyzePacket(long recordNumber, ProtocolDecodeResult decoding)
    {
        if (decoding.Value is not EthernetDecodeResult { Value: DecodedEthernet ethernet })
            return [];

        var fragment = ethernet.Payload.Value switch
        {
            IPv4DecodeResult { Value: DecodedIPv4 { Payload.Value: IPv4FragmentPayload payload } packet } =>
                IpFragment.FromIPv4(ethernet.PayloadBytes, packet, payload),
            IPv6DecodeResult { Value: DecodedIPv6 packet } => IpFragment.FromIPv6(ethernet.PayloadBytes, packet),
            _ => null
        };

        if (fragment is null)
            return [];

        var vlan = new VlanStackKey(ethernet.Frame.Tags);

        return GetReassembly().AddFragment(recordNumber, fragment, vlan);
    }

    public ImmutableArray<IpReassemblyEvent> Finish(IpReassemblyAnalysisReason reason) => reassembly?.Finish(reason) ?? [];

    public void Dispose() => reassembly?.Dispose();

    private IpReassemblyAnalyzer GetReassembly()
    {
        if (reassembly is null)
        {
            reassembly = new IpReassemblyAnalyzer(options);
            reassembly.AdvanceTime(clock);
        }

        return reassembly;
    }
}
