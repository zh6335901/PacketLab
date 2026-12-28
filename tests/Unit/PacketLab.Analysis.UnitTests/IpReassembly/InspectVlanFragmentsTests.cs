using FsCheck;
using FsCheck.Fluent;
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
    [Arguments(4, "88A800648100002B")]
    [Arguments(4, "88A800658100002A")]
    [Arguments(4, "88A80064")]
    public async Task Different_vlan_stacks_reassemble_independently(int version, string otherTags)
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

    [Test]
    public async Task An_untagged_frame_cannot_complete_a_priority_tagged_datagram()
    {
        var (first, tail) = Fragments(4);
        using var inspection = new PacketInspection();
        inspection.AnalyzePacket(1, Decode(first, "81000000"));

        var untagged = inspection.AnalyzePacket(2, Decode(tail, "")).Single();
        var tagged = inspection.AnalyzePacket(3, Decode(tail, "81000000")).Single();

        await Assert.That(untagged.Status).IsEqualTo(IpReassemblyStatus.Pending);
        await Assert.That(tagged.Status).IsEqualTo(IpReassemblyStatus.Complete);
        await Assert.That(tagged.RecordNumbers is [1, 3]).IsTrue();
    }

    [Test]
    public void Changing_priority_and_drop_eligibility_preserves_reassembly() =>
        Prop.ForAll((byte outer, byte inner) =>
        {
            var (first, tail) = Fragments(6);
            var remarked = $"88A8{outer % 16:X1}0648100{inner % 16:X1}02A";
            using var inspection = new PacketInspection();
            inspection.AnalyzePacket(1, Decode(first, "88A800648100002A"));

            var result = inspection.AnalyzePacket(2, Decode(tail, remarked)).Single();

            return result.Status == IpReassemblyStatus.Complete && result.RecordNumbers is [1, 2];
        }).Check(Config.QuickThrowOnFailure);

    [Test]
    [Arguments(4)]
    [Arguments(6)]
    public async Task Record_limits_apply_only_to_the_matching_vlan(int version)
    {
        var (first, tail) = Fragments(version);
        using var inspection = new PacketInspection(new(IpReassemblyOptions.Default, maxRecordsPerDatagram: 1, maxRecordAge: 100));
        inspection.AnalyzePacket(1, Decode(first, "8100002A"));

        var other = inspection.AnalyzePacket(2, Decode(tail, "8100002B")).Single();
        var limited = inspection.AnalyzePacket(3, Decode(tail, "8100B02A"));
        var remaining = inspection.Finish(IpReassemblyAnalysisReason.EndOfCapture).Single();

        await Assert.That(other.Status).IsEqualTo(IpReassemblyStatus.Pending);
        await Assert.That(limited.SelectMany(e => e.RecordNumbers).Order().SequenceEqual([1L, 3L])).IsTrue();
        await Assert.That(limited.All(e => e.Status == IpReassemblyStatus.Discarded &&
            e.Reason == IpReassemblyAnalysisReason.RecordAssociationLimit && e.Packet is null)).IsTrue();
        await Assert.That(remaining.RecordNumbers is [2]).IsTrue();
    }

    [Test]
    public async Task Expiring_one_vlan_frees_a_shared_datagram_slot_and_keeps_newer_fragments()
    {
        var (first, tail) = Fragments(6);
        using var inspection = LimitedInspection(maxDatagrams: 2, maxBufferedBytes: 1024);
        inspection.AdvanceTime(0);
        inspection.AnalyzePacket(1, Decode(first, "8100002A"));
        inspection.AdvanceTime(500_000_000);
        inspection.AnalyzePacket(2, Decode(first, "8100002B"));

        var full = inspection.AnalyzePacket(3, Decode(first, "8100002C")).Single();
        inspection.AdvanceTime(1_000_000_000);
        var expired = inspection.Expire(4).Single();
        var admitted = inspection.AnalyzePacket(4, Decode(first, "8100002C")).Single();
        var completed = inspection.AnalyzePacket(5, Decode(tail, "8100002B")).Single();

        await Assert.That(full.Reassembly.DiagnosticCode).IsEqualTo(IpReassemblyDiagnosticCode.DatagramTableLimit);
        await Assert.That(expired.Reassembly.DiagnosticCode).IsEqualTo(IpReassemblyDiagnosticCode.TimedOut);
        await Assert.That(expired.RecordNumbers is [1]).IsTrue();
        await Assert.That(admitted.Status).IsEqualTo(IpReassemblyStatus.Pending);
        await Assert.That(admitted.RecordNumbers is [4]).IsTrue();
        await Assert.That(completed.Status).IsEqualTo(IpReassemblyStatus.Complete);
        await Assert.That(completed.RecordNumbers is [2, 5]).IsTrue();
    }

    [Test]
    public async Task Vlans_share_the_byte_budget_and_can_reuse_expired_capacity()
    {
        byte[] first = [.. Convert.FromHexString("00000000000000000000000008004500006400012000401100000A0000000B000000"), .. new byte[80]];
        using var inspection = LimitedInspection(maxDatagrams: 8, maxBufferedBytes: 128);
        var accepted = inspection.AnalyzePacket(1, Decode(first, "8100002A")).Single();

        var full = inspection.AnalyzePacket(2, Decode(first, "8100002B")).Single();
        inspection.AdvanceTime(1_000_000_000);
        inspection.Expire(3);
        var admitted = inspection.AnalyzePacket(3, Decode(first, "8100002B")).Single();

        await Assert.That(accepted.Status).IsEqualTo(IpReassemblyStatus.Pending);
        await Assert.That(full.Reassembly.DiagnosticCode).IsEqualTo(IpReassemblyDiagnosticCode.BufferLimit);
        await Assert.That(admitted.Status).IsEqualTo(IpReassemblyStatus.Pending);
        await Assert.That(admitted.RecordNumbers is [3]).IsTrue();
    }

    private static PacketInspection LimitedInspection(int maxDatagrams, int maxBufferedBytes)
    {
        var options = new IpReassemblyOptions(maxDatagrams, maxBufferedBytes,
            maxDatagramBytes: 65575, maxFragmentsPerDatagram: 32, timeoutSeconds: 1);

        return new PacketInspection(new(options, maxRecordsPerDatagram: 32, maxRecordAge: 100));
    }

    private static ProtocolDecodeResult Decode(byte[] frame, string tags) =>
        ProtocolDecoder.Decode(TaggedSnap(frame, tags), LinkLayerProtocol.Ethernet);
}
