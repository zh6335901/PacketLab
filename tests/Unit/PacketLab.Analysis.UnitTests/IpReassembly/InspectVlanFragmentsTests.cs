using PacketLab.Analysis.IpReassembly;
using PacketLab.Protocols;
using PacketLab.Protocols.IP.Reassembly;
using static PacketLab.Testing.EthernetFragmentSamples;

namespace PacketLab.Analysis.UnitTests.IpReassembly;

public class InspectVlanFragmentsTests
{
    [Test]
    [Arguments(4, "810000648100002A")]
    [Arguments(6, "810000648100002A")]
    [Arguments(4, "88A8006488A8002A")]
    [Arguments(6, "88A8006488A8002A")]
    [Arguments(4, "8100002A88A80064")]
    [Arguments(6, "8100002A88A80064")]
    public async Task Fragments_differing_only_in_TPID_or_tag_order_reassemble_independently(int version, string otherTags)
    {
        const string tags = "88A800648100002A";
        var (first, tail) = Fragments(version);
        using var inspection = new PacketInspection();
        inspection.AnalyzePacket(1, Decode(first, tags));

        var otherTail = inspection.AnalyzePacket(2, Decode(tail, otherTags)).Single();
        var original = inspection.AnalyzePacket(3, Decode(tail, tags)).Single();
        var other = inspection.AnalyzePacket(4, Decode(first, otherTags)).Single();

        await Assert.That(otherTail.Status).IsEqualTo(IpReassemblyStatus.Pending);
        await Assert.That(original.Status).IsEqualTo(IpReassemblyStatus.Complete);
        await Assert.That(original.RecordNumbers is [1, 3]).IsTrue();
        await Assert.That(other.Status).IsEqualTo(IpReassemblyStatus.Complete);
        await Assert.That(other.RecordNumbers is [2, 4]).IsTrue();
    }

    private static ProtocolDecodeResult Decode(byte[] frame, string tags) =>
        ProtocolDecoder.Decode(TaggedSnap(frame, tags), LinkLayerProtocol.Ethernet);
}
