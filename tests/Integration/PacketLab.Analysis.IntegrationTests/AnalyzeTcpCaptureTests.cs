using PacketLab.Analysis.Pcap;
using PacketLab.Pcap;
using PacketLab.Protocols;
using PacketLab.Protocols.Ethernet;
using PacketLab.Protocols.IP.IPv4;
using PacketLab.Protocols.IP.IPv6;
using PacketLab.Protocols.Tcp;

namespace PacketLab.Analysis.IntegrationTests;

public class AnalyzeTcpCaptureTests
{
    [Test]
    public async Task Both_byte_orders_preserve_packet_data_and_reach_the_valid_record_after_diagnostics()
    {
        // Arrange
        using var littleStream = OpenSample("tcp-little");
        using var bigStream = OpenSample("tcp-big");
        var little = OpenReader(littleStream);
        var big = OpenReader(bigStream);

        // Act
        var packets = Enumerable.Range(0, 16).Select(_ => ReadPacket(big)).ToArray();
        var counterparts = Enumerable.Range(0, 16).Select(_ => ReadPacket(little)).ToArray();

        // Assert
        await Assert.That(little.Header.ByteOrder).IsEqualTo(PcapByteOrder.LittleEndian);
        await Assert.That(big.Header.ByteOrder).IsEqualTo(PcapByteOrder.BigEndian);
        await Assert.That(packets.Zip(counterparts).All(pair =>
            pair.First.Timestamp == pair.Second.Timestamp &&
            pair.First.OriginalLength == pair.Second.OriginalLength &&
            pair.First.Data.Span.SequenceEqual(pair.Second.Data.Span))).IsTrue();
        await Assert.That(packets.Select(p => (int)p.Timestamp.Seconds).SequenceEqual(Enumerable.Range(1, 16))).IsTrue();
        await Assert.That(packets.All(p => p.OriginalLength == 70000u)).IsTrue();
        await Assert.That(packets.All(p => Ethernet(PcapAnalysis.Decode(big.Header, p)).Frame.Source.ToString() == "02:00:00:00:00:01")).IsTrue();
        var last = Segment(Tcp(IPv6(Ethernet(PcapAnalysis.Decode(big.Header, packets[^1]))).Payload));
        await Assert.That(last.IsComplete).IsTrue();
        await Assert.That(last.Checksum.Value).IsEqualTo(TcpChecksumStatus.Match);
        await Assert.That(Hex(last.Payload)).IsEqualTo("CAFE01");
        await Assert.That(little.ReadNext() is PcapEndOfFile).IsTrue();
        await Assert.That(big.ReadNext() is PcapEndOfFile).IsTrue();
    }

    [Test]
    [Arguments(SampleRecord.MaximumHeader, 60, 63u, "CAFE01", TcpChecksumStatus.Match)]
    [Arguments(SampleRecord.InvalidOption, 24, 27u, "CAFE01", TcpChecksumStatus.Match)]
    [Arguments(SampleRecord.SourceRoute, 20, 23u, "CAFE01", TcpChecksumStatus.Match)]
    [Arguments(SampleRecord.ChangedPayload, 20, 23u, "CAFE00", TcpChecksumStatus.Mismatch)]
    [Arguments(SampleRecord.ZeroChecksum, 20, 22u, "358A", TcpChecksumStatus.Match)]
    public async Task Ipv4_tcp_preserves_fields_boundaries_and_checksum(SampleRecord record,
        int headerLength, uint declaredLength, string payload, TcpChecksumStatus checksum)
    {
        // Act
        var tcp = Segment(Tcp(IPv4(ReadRecord(record)).Payload));

        // Assert
        await Assert.That(tcp.Header.SourcePort).IsEqualTo((ushort)43981);
        await Assert.That(tcp.Header.DestinationPort).IsEqualTo((ushort)65244);
        await Assert.That(tcp.Header.HeaderLength).IsEqualTo(headerLength);
        await Assert.That(tcp.DeclaredLength).IsEqualTo(declaredLength);
        await Assert.That(Hex(tcp.Payload)).IsEqualTo(payload);
        await Assert.That(tcp.Checksum.Value).IsEqualTo(checksum);
    }

    [Test]
    [Arguments(SampleRecord.ExtensionChain)]
    [Arguments(SampleRecord.AtomicFragment)]
    [Arguments(SampleRecord.FinalValidSegment)]
    public async Task Ipv6_located_tcp_preserves_fields_boundaries_and_checksum(SampleRecord record)
    {
        // Act
        var tcp = Segment(Tcp(IPv6(ReadRecord(record)).Payload));

        // Assert
        await Assert.That(tcp.Header.SourcePort).IsEqualTo((ushort)43981);
        await Assert.That(tcp.Header.DestinationPort).IsEqualTo((ushort)65244);
        await Assert.That(tcp.Header.HeaderLength).IsEqualTo(20);
        await Assert.That(tcp.DeclaredLength).IsEqualTo(23u);
        await Assert.That(Hex(tcp.Payload)).IsEqualTo("CAFE01");
        await Assert.That(tcp.Checksum.Value).IsEqualTo(TcpChecksumStatus.Match);
    }

    [Test]
    public async Task Maximum_tcp_header_retains_options_and_excludes_ip_trailing_bytes()
    {
        // Act
        var ip = IPv4(ReadRecord(SampleRecord.MaximumHeader));

        // Assert
        var tcp = Segment(Tcp(ip.Payload));
        await Assert.That(ip.Packet.ChecksumStatus).IsEqualTo(IPv4ChecksumStatus.Match);
        await Assert.That(Hex(ip.Packet.TrailingBytes)).IsEqualTo("DEADBEEF");
        await Assert.That(tcp.Options.Items.Length).IsEqualTo(8);
        await Assert.That(tcp.Options.Padding.Length).IsEqualTo(5);
        await Assert.That(tcp.Header.SequenceNumber).IsEqualTo(0x81234567u);
        await Assert.That(tcp.Header.AcknowledgmentNumber).IsEqualTo(0xfedcba98u);
        await Assert.That(tcp.Header.Flags).IsEqualTo((TcpFlags)0x1db);
    }

    [Test]
    public async Task Ipv6_extensions_locate_tcp_and_keep_trailing_bytes_separate()
    {
        // Act
        var ip = IPv6(ReadRecord(SampleRecord.ExtensionChain));

        // Assert
        await Assert.That(ip.RemainingOffset).IsEqualTo(56);
        await Assert.That(ip.Extensions.Length).IsEqualTo(2);
        await Assert.That(ip.Capture is IPv6Payload.KnownLength known && Hex(known.TrailingBytes) == "DEAD").IsTrue();
    }

    [Test]
    public async Task Invalid_data_offset_is_retained_inside_ipv4()
    {
        // Act
        var tcp = Tcp(IPv4(ReadRecord(SampleRecord.InvalidDataOffset)).Payload);

        // Assert
        await Assert.That(tcp is TcpParseResult.InvalidDataOffset { Header.DataOffset: 4, DeclaredLength: 23 }).IsTrue();
    }

    [Test]
    public async Task Fixed_header_truncation_is_retained_inside_ipv6()
    {
        // Act
        var tcp = Tcp(IPv6(ReadRecord(SampleRecord.TruncatedHeader)).Payload);

        // Assert
        await Assert.That(tcp is TcpParseResult.HeaderTruncated { DeclaredLength: 23, RemainingBytes.Length: 18 }).IsTrue();
    }

    [Test]
    public async Task Options_truncation_retains_the_declared_header_length()
    {
        // Act
        var tcp = Tcp(IPv4(ReadRecord(SampleRecord.TruncatedOptions)).Payload);

        // Assert
        await Assert.That(tcp is TcpParseResult.OptionsTruncated
        { Header.HeaderLength: 60, DeclaredLength: 63, RemainingBytes.Length: 22 }).IsTrue();
    }

    [Test]
    public async Task Payload_truncation_preserves_tcp_fields_without_claiming_a_checksum_result()
    {
        // Act
        var tcp = Segment(Tcp(IPv6(ReadRecord(SampleRecord.TruncatedPayload)).Payload));

        // Assert
        await Assert.That(tcp.Header.SourcePort).IsEqualTo((ushort)43981);
        await Assert.That(tcp.Header.DestinationPort).IsEqualTo((ushort)65244);
        await Assert.That(tcp.Header.HeaderLength).IsEqualTo(20);
        await Assert.That(tcp.DeclaredLength).IsEqualTo(23u);
        await Assert.That(Hex(tcp.Payload)).IsEqualTo("CAFE");
        await Assert.That(tcp.Checksum.Value).IsEqualTo(new TcpChecksumUnavailable(TcpUnavailableReason.PayloadTruncated));
    }

    [Test]
    public async Task Malformed_option_has_a_structured_boundary_diagnostic()
    {
        // Act
        var tcp = Segment(Tcp(IPv4(ReadRecord(SampleRecord.InvalidOption)).Payload));

        // Assert
        await Assert.That(tcp.Options.Items.Single().Value.Value)
            .IsEqualTo(new TcpOptionValue.Invalid(TcpOptionFailure.ExceedsHeader, 5, 4));
    }

    [Test]
    public async Task Unknown_routing_destination_preserves_tcp_without_claiming_a_checksum_result()
    {
        // Act
        var tcp = Segment(Tcp(IPv6(ReadRecord(SampleRecord.UnknownRoutingDestination)).Payload));

        // Assert
        await Assert.That(tcp.Header.SourcePort).IsEqualTo((ushort)43981);
        await Assert.That(tcp.Header.DestinationPort).IsEqualTo((ushort)65244);
        await Assert.That(tcp.Header.HeaderLength).IsEqualTo(20);
        await Assert.That(tcp.DeclaredLength).IsEqualTo(23u);
        await Assert.That(Hex(tcp.Payload)).IsEqualTo("CAFE01");
        await Assert.That(tcp.Checksum.Value).IsEqualTo(new TcpChecksumUnavailable(TcpUnavailableReason.PseudoHeaderUnavailable));
    }

    [Test]
    public async Task Ipv4_fragment_stops_before_tcp_decoding()
    {
        // Act
        var ip = IPv4(ReadRecord(SampleRecord.Ipv4Fragment));

        // Assert
        await Assert.That(ip.Payload is IPv4FragmentPayload { Protocol: 6, MoreFragments: true }).IsTrue();
    }

    [Test]
    public async Task Ipv6_fragment_stops_before_tcp_decoding()
    {
        // Act
        var ip = IPv6(ReadRecord(SampleRecord.Ipv6Fragment));

        // Assert
        await Assert.That(ip.Payload is IPv6FragmentPayload { Fragment: { NextHeader: 6, MoreFragments: true } }).IsTrue();
    }

    [Test]
    public async Task Invalid_extension_chain_stops_before_tcp_decoding()
    {
        // Act
        var ip = IPv6(ReadRecord(SampleRecord.InvalidExtensionChain));

        // Assert
        await Assert.That(ip.Payload is IPv6PayloadUnavailable { Reason: IPv6PayloadFailure.Invalid }).IsTrue();
    }

    public enum SampleRecord
    {
        MaximumHeader = 1, ExtensionChain = 2, InvalidDataOffset = 3, TruncatedHeader = 4,
        TruncatedOptions = 5, TruncatedPayload = 6, InvalidOption = 7, UnknownRoutingDestination = 8,
        SourceRoute = 9, AtomicFragment = 10, Ipv4Fragment = 11, Ipv6Fragment = 12,
        InvalidExtensionChain = 13, ChangedPayload = 14, ZeroChecksum = 15, FinalValidSegment = 16
    }

    private static FileStream OpenSample(string sample) =>
        File.OpenRead(Path.Combine(AppContext.BaseDirectory, "TestData", "Pcap", sample + ".pcap"));
    private static PcapReader OpenReader(Stream stream) =>
        PcapReader.Open(stream, PcapReaderOptions.Default) is PcapReader reader ? reader : throw new InvalidOperationException("Expected a readable PCAP.");
    private static PcapPacket ReadPacket(PcapReader reader) =>
        reader.ReadNext() is PcapPacket packet ? packet : throw new InvalidOperationException("Expected another packet.");
    private static DecodedEthernet ReadRecord(SampleRecord record)
    {
        using var stream = OpenSample("tcp-little");
        var reader = OpenReader(stream);
        for (var number = 1; number < (int)record; number++) ReadPacket(reader);
        return Ethernet(PcapAnalysis.Decode(reader.Header, ReadPacket(reader)));
    }
    private static DecodedEthernet Ethernet(ProtocolDecodeResult decoding) =>
        decoding is EthernetDecodeResult result && result is DecodedEthernet frame
            ? frame : throw new InvalidOperationException("Expected Ethernet.");
    private static DecodedIPv4 IPv4(DecodedEthernet frame) =>
        frame.Payload is IPv4DecodeResult result && result is DecodedIPv4 ip ? ip : throw new InvalidOperationException("Expected IPv4.");
    private static DecodedIPv6 IPv6(DecodedEthernet frame) =>
        frame.Payload is IPv6DecodeResult result && result is DecodedIPv6 ip ? ip : throw new InvalidOperationException("Expected IPv6.");
    private static TcpParseResult Tcp(IPv4PayloadResult payload) =>
        payload is TcpParseResult tcp ? tcp : throw new InvalidOperationException("Expected TCP inside IPv4.");
    private static TcpParseResult Tcp(IPv6PayloadResult payload) =>
        payload is TcpParseResult tcp ? tcp : throw new InvalidOperationException("Expected TCP inside IPv6.");
    private static TcpSegment Segment(TcpParseResult result) =>
        result is TcpSegment tcp ? tcp : throw new InvalidOperationException($"Expected a TCP segment, got {result.Value}.");
    private static string Hex(ReadOnlyMemory<byte> bytes) => Convert.ToHexString(bytes.Span);
}
