using FsCheck;
using FsCheck.Fluent;
using PacketLab.Protocols.Arp;
using PacketLab.Protocols.Ethernet;
using PacketLab.Protocols.IP.IPv4;
using PacketLab.Protocols.IP.IPv6;

namespace PacketLab.Protocols.UnitTests.Ethernet;

public class DecodeEncapsulationTests
{
    private const string Macs = "001122334455665544332211";

    [Test]
    [Arguments("8100B000", 0x8100, 0xB000, 5, true, 0)]
    [Arguments("88A8002A", 0x88A8, 0x002A, 0, false, 42)]
    [Arguments("8100CFFE", 0x8100, 0xCFFE, 6, false, 4094)]
    [Arguments("88A81FFF", 0x88A8, 0x1FFF, 0, true, 4095)]
    public async Task Single_tag_preserves_wire_fields(string hex, int tpid, int tci, int pcp, bool dei, int vid)
    {
        var decoded = Frame(hex + "0800ABCD0000");
        var tag = decoded.Frame.Tags.Single();

        await Assert.That(((int)tag.Tpid, (int)tag.Tci, tag.Pcp, tag.Dei, tag.Vid)).IsEqualTo((tpid, tci, pcp, dei, vid));
        await Assert.That(decoded.PayloadOffset).IsEqualTo(18);
        await Assert.That(Hex(decoded.PayloadBytes)).IsEqualTo("ABCD0000");
        await Assert.That(decoded.Payload is IPv4DecodeResult { Value: IPv4ParseResult.IncompleteHeader { CapturedLength: 4 } }).IsTrue();
    }

    [Test]
    [Arguments("8100", 0, 14, 0, VlanStopReason.IncompleteTci)]
    [Arguments("88A8FF", 0, 14, 1, VlanStopReason.IncompleteTci)]
    [Arguments("88A80064", 1, 16, 0, VlanStopReason.IncompleteLengthOrType)]
    [Arguments("88A8006481", 1, 16, 1, VlanStopReason.IncompleteLengthOrType)]
    [Arguments("88A80064810000", 1, 18, 1, VlanStopReason.IncompleteTci)]
    [Arguments("88A800648100002A08", 2, 20, 1, VlanStopReason.IncompleteLengthOrType)]
    public async Task Short_tags_retain_confirmed_fields(string hex, int count, int offset, int available, VlanStopReason reason)
    {
        var stop = Decode(hex) is EthernetParseResult.VlanStop item ? item : throw new InvalidOperationException();

        await Assert.That((stop.Tags.Length, stop.Offset, stop.AvailableLength, stop.Reason)).IsEqualTo((count, offset, available, reason));
        await Assert.That(stop.RequiredLength).IsEqualTo(2);
        await Assert.That(stop.Source.ToString()).IsEqualTo("66:55:44:33:22:11");
    }

    [Test]
    public async Task The_tag_limit_allows_a_final_type_and_retains_the_next_tag_for_inspection()
    {
        var chain = string.Concat(Enumerable.Repeat("8100002A", EthernetParser.MaxTags));
        var full = Frame(chain + "88B50100");
        var stopped = Decode(chain + "88A8FFFF0800") is EthernetParseResult.VlanStop item ? item : throw new InvalidOperationException();

        await Assert.That(full.Frame.Tags.Length).IsEqualTo(EthernetParser.MaxTags);
        await Assert.That(full.Payload is UnsupportedEtherType { EtherType: 0x88b5 }).IsTrue();
        await Assert.That(stopped.Reason).IsEqualTo(VlanStopReason.TagLimit);
        await Assert.That(stopped.Tags.Length).IsEqualTo(EthernetParser.MaxTags);
        await Assert.That(Hex(stopped.RemainingBytes)).IsEqualTo("88A8FFFF0800");
    }

    [Test]
    [Arguments("0000", "0000", "CAFE")]
    [Arguments("05DC", "05DC", "CAFE")]
    [Arguments("05DD", "invalid", "CAFE")]
    [Arguments("05FF", "invalid", "CAFE")]
    [Arguments("0600", "type", "CAFE")]
    public async Task Length_type_boundaries_apply_before_and_after_tags(string field, string expected, string data)
    {
        var results = new[] { "", "8100002A" }.Select(prefix => Decode(prefix + field + data).Value switch
        {
            DecodedEthernet { Frame.DeclaredLength: { } value } => value.ToString("X4"),
            DecodedEthernet { Payload.Value: UnsupportedEtherType } => "type",
            EthernetParseResult.InvalidLengthOrType invalid when invalid.Value.ToString("X4") == field => "invalid",
            _ => "unexpected"
        }).ToArray();

        await Assert.That(results).IsEquivalentTo([expected, expected]);
    }

    [Test]
    [Arguments("0000CAFE", "", "CAFE", false, LlcOutcome.Empty)]
    [Arguments("0003424203", "424203", "", false, LlcOutcome.UnsupportedService)]
    [Arguments("00034242", "4242", "", true, LlcOutcome.IncompleteLlc)]
    [Arguments("0002424203", "4242", "03", false, LlcOutcome.IncompleteLlc)]
    [Arguments("00034242030000", "424203", "0000", false, LlcOutcome.UnsupportedService)]
    public async Task Length_splits_only_captured_client_data(string hex, string client, string tail, bool truncated, LlcOutcome reason)
    {
        var frame = Frame(hex);

        await Assert.That((Hex(frame.Frame.ClientData), Hex(frame.Frame.TrailingBytes), frame.Frame.IsDataTruncated)).IsEqualTo((client, tail, truncated));
        await Assert.That(frame.Payload is UndecodedLlc llc && llc.Reason == reason).IsTrue();
    }

    [Test]
    [Arguments("0005434303DEAD", LlcFormat.Unnumbered, "03", "DEAD")]
    [Arguments("000543430011FF", LlcFormat.Information, "0011", "FF")]
    [Arguments("000543430122FF", LlcFormat.Supervisory, "0122", "FF")]
    public async Task Llc_preserves_service_bits_and_wire_order(string hex, LlcFormat format, string control, string remaining)
    {
        var frame = Frame(hex);
        var llc = frame.Llc!;

        await Assert.That(llc is { Dsap: 0x43, Ssap: 0x43, GroupService: true, Response: true }).IsTrue();
        await Assert.That(llc.Format).IsEqualTo(format);
        await Assert.That(Hex(llc.Control)).IsEqualTo(control);
        await Assert.That(Hex(frame.PayloadBytes)).IsEqualTo(remaining);
    }

    [Test]
    [Arguments("0008", 14, 3, 0, LlcOutcome.IncompleteLlc, false)]
    [Arguments("0008AA", 14, 3, 1, LlcOutcome.IncompleteLlc, false)]
    [Arguments("0008AAAA", 14, 3, 2, LlcOutcome.IncompleteLlc, false)]
    [Arguments("0003424200FF", 14, 4, 3, LlcOutcome.IncompleteLlc, true)]
    [Arguments("0004424201", 14, 4, 3, LlcOutcome.IncompleteLlc, false)]
    [Arguments("0008AAAA03", 17, 5, 0, LlcOutcome.IncompleteSnap, false)]
    [Arguments("0008AAAA0300", 17, 5, 1, LlcOutcome.IncompleteSnap, false)]
    [Arguments("0008AAAA030000", 17, 5, 2, LlcOutcome.IncompleteSnap, false)]
    [Arguments("0008AAAA03000000", 17, 5, 3, LlcOutcome.IncompleteSnap, false)]
    [Arguments("0007AAAA030000000800", 17, 5, 4, LlcOutcome.IncompleteSnap, true)]
    public async Task Header_shortages_distinguish_declared_bounds_from_missing_capture(string hex, int offset, int required,
        int available, LlcOutcome reason, bool exceedsDeclaration)
    {
        var frame = Frame(hex);
        var shortage = frame.HeaderShortage!;

        await Assert.That((shortage.Offset, shortage.RequiredLength, shortage.AvailableLength, shortage.ExceedsDeclaredLength))
            .IsEqualTo((offset, required, available, exceedsDeclaration));
        await Assert.That(frame.Payload is UndecodedLlc llc && llc.Reason == reason).IsTrue();
    }

    [Test]
    [Arguments("0806", typeof(ArpParseResult))]
    [Arguments("0800", typeof(IPv4DecodeResult))]
    [Arguments("86DD", typeof(IPv6DecodeResult))]
    [Arguments("88B5", typeof(UnsupportedEtherType))]
    public async Task Snap_uses_the_zero_OUI_protocol_space(string pid, Type expected)
    {
        var frame = Frame("8100002A000AAAAA03000000" + pid + "0000CAFE");

        await Assert.That(frame.Payload.Value!.GetType()).IsEqualTo(expected);
        await Assert.That(frame.PayloadOffset).IsEqualTo(26);
        await Assert.That(Hex(frame.PayloadBytes)).IsEqualTo("0000");
        await Assert.That(Hex(frame.Frame.TrailingBytes)).IsEqualTo("CAFE");
    }

    [Test]
    public async Task Double_tagged_ethernet_ii_dispatches_at_the_final_field()
    {
        var frame = Frame("88A800648100002A0800450000141234400040013C7EC0000201C6336402");

        await Assert.That(frame.Frame.Tags is [{ Tpid: 0x88a8, Vid: 100 }, { Tpid: 0x8100, Vid: 42 }]).IsTrue();
        await Assert.That(frame.PayloadOffset).IsEqualTo(22);
        await Assert.That(frame.Payload is IPv4DecodeResult { Value: DecodedIPv4 }).IsTrue();
    }

    [Test]
    public async Task Complete_snap_arp_and_ipv6_use_the_existing_decoders()
    {
        var arp = Frame("0024AAAA0300000008060001080006040001020000000001C0000201000000000000C0000202CAFE");
        var ipv6 = Frame("0030AAAA0300000086DD6000000000003B4020010DB8000000000000000000000001FF020000000000000000000000000002CAFE");

        await Assert.That(arp.Payload is ArpParseResult { Value: ArpPacket { Operation: 1, RemainingBytes.Length: 0 } }).IsTrue();
        await Assert.That(ipv6.Payload is IPv6DecodeResult { Value: DecodedIPv6 { Header.HopLimit: 64 } }).IsTrue();
        await Assert.That((Hex(arp.Frame.TrailingBytes), Hex(ipv6.Frame.TrailingBytes))).IsEqualTo(("CAFE", "CAFE"));
    }

    [Test]
    public async Task An_organization_protocol_number_remains_opaque()
    {
        var frame = Frame("000AAAAA0301020308004500");

        await Assert.That(frame.Payload is UndecodedLlc { Reason: LlcOutcome.UnsupportedOui }).IsTrue();
        await Assert.That(frame.Snap is { Oui: 0x010203, ProtocolId: 0x0800 }).IsTrue();
        await Assert.That(Hex(frame.PayloadBytes)).IsEqualTo("4500");
    }

    [Test]
    public void Arbitrary_tagged_length_data_can_be_reconstructed_without_loss() =>
        Prop.ForAll((byte[] payload, ushort tci, byte declared) =>
        {
            var frame = Frame($"88A800648100{tci:X4}{declared:X4}" + Convert.ToHexString(payload));
            var layers = Hex(frame.Llc?.Bytes ?? default) + Hex(frame.Snap?.Bytes ?? default);
            var result = layers + Hex(frame.PayloadBytes) + Hex(frame.Frame.TrailingBytes);

            return result == Convert.ToHexString(payload) && frame.Frame.DataOffset == 22 &&
                frame.Frame.Tags is [{ Tpid: 0x88a8, Vid: 100 }, { Tpid: 0x8100 } tag] && tag.Tci == tci;
        }).Check(Config.QuickThrowOnFailure);

    private static string Hex(ReadOnlyMemory<byte> memory) => Convert.ToHexString(memory.Span);
    private static EthernetDecodeResult Decode(string hex) => DecodedEthernet.Decode(Convert.FromHexString(Macs + hex));
    private static DecodedEthernet Frame(string hex) => Decode(hex) is DecodedEthernet frame ? frame : throw new InvalidOperationException();
}
