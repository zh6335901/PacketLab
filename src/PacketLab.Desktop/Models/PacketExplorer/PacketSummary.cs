using PacketLab.Desktop.Localization;
using PacketLab.Protocols;
using PacketLab.Protocols.Arp;
using PacketLab.Protocols.Ethernet;
using PacketLab.Protocols.IP;
using PacketLab.Protocols.IP.IPv4;
using PacketLab.Protocols.IP.IPv6;
using PacketLab.Protocols.Tcp;
using PacketLab.Protocols.Udp;
using System.Buffers.Binary;

namespace PacketLab.Desktop.Models.PacketExplorer;

internal enum Protocol : byte { Raw, Ethernet, Arp, IPv4, IPv6, Tcp, Udp, VLAN, LLC, SNAP }

[Flags]
internal enum PacketIssue : ushort
{
    None = 0, Unsupported = 1, Truncated = 2, Invalid = 4, Mismatch = 8, Unknown = 16,
    ChecksumUnavailable = 32, NoTime = 64, InvalidTime = 128, InvalidCaptureLength = 256, ResourceLimit = 512
}

internal enum AddressKind : byte { None, Mac, IPv4, IPv6 }

internal readonly record struct PacketAddress(ulong High, ulong Low, AddressKind Kind)
{
    internal static PacketAddress From(IPv4Address address)
    {
        var packed = (uint)address.Octet0 << 24 | (uint)address.Octet1 << 16 | (uint)address.Octet2 << 8 | address.Octet3;

        return new(0, packed, AddressKind.IPv4);
    }

    internal static PacketAddress From(IPv6Address address) => new(address.High, address.Low, AddressKind.IPv6);

    internal static PacketAddress From(MacAddress address)
    {
        ulong high = (ulong)address.Octet0 << 40 | (ulong)address.Octet1 << 32 | (ulong)address.Octet2 << 24;
        uint low = (uint)address.Octet3 << 16 | (uint)address.Octet4 << 8 | address.Octet5;

        return new(0, high | low, AddressKind.Mac);
    }

    internal static PacketAddress FromArp(ReadOnlySpan<byte> address, ushort type) => (type, address.Length) switch
    {
        (0x0800, 4) => new(0, BinaryPrimitives.ReadUInt32BigEndian(address), AddressKind.IPv4),
        (0x86dd, 16) => new(BinaryPrimitives.ReadUInt64BigEndian(address),
            BinaryPrimitives.ReadUInt64BigEndian(address[8..]), AddressKind.IPv6),
        _ => default
    };

    public override string ToString() => Kind switch
    {
        AddressKind.Mac => $"{Low >> 40:X2}:{(byte)(Low >> 32):X2}:{(byte)(Low >> 24):X2}:{(byte)(Low >> 16):X2}:{(byte)(Low >> 8):X2}:{(byte)Low:X2}",
        AddressKind.IPv4 => new IPv4Address((byte)(Low >> 24),
            (byte)(Low >> 16),
                (byte)(Low >> 8), (byte)Low).ToString(),
        AddressKind.IPv6 => new IPv6Address(High, Low).ToString(),
        _ => Strings.Unknown
    };

    internal string Endpoint(ushort? port) => (Kind, port) switch
    {
        (_, null) => ToString(),
        (AddressKind.IPv6, _) => $"[{this}]:{port}",
        _ => $"{this}:{port}"
    };
}

internal readonly record struct FragmentSlice(int Offset, int Start, int Length, bool More, int IpStart)
{
    internal int End => Offset + Length;
    internal bool Covers(int offset) => offset >= Offset && offset < End;
}

internal readonly record struct PacketSummary(PacketAddress Source, PacketAddress Destination, PacketIssue Issue,
    Protocol Protocol, ushort SourcePort, ushort DestinationPort, bool HasPorts,
    ushort Detail, byte IpVersion)
{
    internal string Name => Protocol switch
    {
        Protocol.Raw => Strings.Raw,
        Protocol.Arp => "ARP",
        Protocol.Tcp => "TCP",
        Protocol.Udp => "UDP",
        _ => Protocol.ToString()
    };

    internal string SourceAddress => Source.Endpoint(HasPorts ? SourcePort : null);
    internal string DestinationAddress => Destination.Endpoint(HasPorts ? DestinationPort : null);
    internal string Transport => HasPorts ? $"{Name} {SourcePort} → {DestinationPort}" : Name;

    internal string Title => (Protocol, Issue, Detail) switch
    {
        (Protocol.VLAN, PacketIssue.ResourceLimit, _) => UIText.Format(Strings.VlanTagLimit, EthernetParser.MaxTags),
        (Protocol.Raw, _, _) => Strings.UnsupportedLinkType,
        (Protocol.Ethernet, PacketIssue.Truncated, _) => Strings.EthernetHeaderTooShort,
        (Protocol.Arp, PacketIssue.Truncated, _) => Strings.IncompleteArpAddress,
        (Protocol.Arp, _, 1) when Source.Low == 0 && Source.Kind == AddressKind.IPv4 => Strings.ArpProbe,
        (Protocol.Arp, _, 1) => Strings.ArpRequest,
        (Protocol.Arp, _, 2) => Strings.ArpReply,
        (Protocol.Arp, _, _) => UIText.Format(Strings.ArpOpcode, Detail),
        (Protocol.Udp, _, _) when HasPorts && Issue.HasFlag(PacketIssue.Invalid) => Strings.InvalidUdpLengthOrChecksum,
        (_, _, _) when Issue.HasFlag(PacketIssue.Invalid) => UIText.Format(Strings.InvalidProtocolField, Name),
        (Protocol.Udp, _, _) when HasPorts && Issue.HasFlag(PacketIssue.Truncated) => Strings.TruncatedUdpPayload,
        (_, _, _) when Issue.HasFlag(PacketIssue.Truncated) => $"{Name} {(Protocol is Protocol.Tcp or Protocol.Udp ? Strings.TruncatedPayloadOrHeader : Strings.Truncated)}",
        (_, _, _) when Issue.HasFlag(PacketIssue.Mismatch) => UIText.Format(Strings.ProtocolChecksumMismatch, Name),
        (Protocol.Tcp, _, > 0) => UIText.Format(Strings.TcpOptionsMss, Detail),
        (Protocol.Udp, _, _) when IpVersion == 6 && Detail > 0 => Strings.Ipv6UdpAfterExtensions,
        (_, _, _) when HasPorts => $"{Name} {SourcePort} → {DestinationPort}",
        (_, _, _) when Issue.HasFlag(PacketIssue.Unsupported) => UIText.Format(Strings.UnsupportedEncapsulation, Name),
        _ => Name
    };

    internal static PacketSummary From(ProtocolDecodeResult decoding) => decoding.Value switch
    {
        EthernetDecodeResult { Value: DecodedEthernet ethernet } => FromEthernet(ethernet),
        EthernetDecodeResult { Value: EthernetParseResult.VlanStop frame } => new(
            PacketAddress.From(frame.Source),
                PacketAddress.From(frame.Destination),
                frame.Reason == VlanStopReason.TagLimit ? PacketIssue.ResourceLimit : PacketIssue.Truncated, Protocol.VLAN, SourcePort: 0, DestinationPort: 0, HasPorts: false, Detail: 0, IpVersion: 0),
        EthernetDecodeResult { Value: EthernetParseResult.InvalidLengthOrType frame } => new(
            PacketAddress.From(frame.Source),
                PacketAddress.From(frame.Destination), PacketIssue.Invalid, Protocol.Ethernet, SourcePort: 0, DestinationPort: 0, HasPorts: false, Detail: 0, IpVersion: 0),
        EthernetDecodeResult => new(default, default, PacketIssue.Truncated, Protocol.Ethernet, SourcePort: 0, DestinationPort: 0, HasPorts: false, Detail: 0, IpVersion: 0),
        _ => new(default, default, PacketIssue.Unsupported, Protocol.Raw, SourcePort: 0, DestinationPort: 0, HasPorts: false, Detail: 0, IpVersion: 0)
    };

    private static PacketSummary FromEthernet(DecodedEthernet ethernet)
    {
        var source = PacketAddress.From(ethernet.Frame.Source);
        var destination = PacketAddress.From(ethernet.Frame.Destination);

        PacketSummary summary = ethernet.Payload.Value switch
        {
            ArpParseResult { Value: ArpPacket arp } => new(
                AddressOrMac(PacketAddress.FromArp(arp.SenderProtocolAddress.Span, arp.ProtocolType), source),
                AddressOrMac(PacketAddress.FromArp(arp.TargetProtocolAddress.Span, arp.ProtocolType), destination),
                arp.Operation is 1 or 2 && arp.HardwareType == 1 && arp.ProtocolType == 0x0800 &&
                    arp.HardwareAddressLength == 6 && arp.ProtocolAddressLength == 4 ? PacketIssue.None : PacketIssue.Unknown,
                Protocol.Arp, Detail: arp.Operation, SourcePort: 0, DestinationPort: 0, HasPorts: false, IpVersion: 0),
            ArpParseResult => new(source, destination, PacketIssue.Truncated, Protocol.Arp, SourcePort: 0, DestinationPort: 0, HasPorts: false, Detail: 0, IpVersion: 0),
            IPv4DecodeResult { Value: DecodedIPv4 ipv4 } => FromIPv4(ipv4),
            IPv6DecodeResult { Value: DecodedIPv6 ipv6 } => FromIPv6(ipv6),
            IPv4DecodeResult ipv4 => new(source, destination, ipv4.Value is IPv4ParseResult.IncompleteHeader
                ? PacketIssue.Truncated : PacketIssue.Invalid, Protocol.IPv4, SourcePort: 0, DestinationPort: 0, HasPorts: false, Detail: 0, IpVersion: 0),
            IPv6DecodeResult ipv6 => new(source, destination, ipv6.Value is IPv6ParseResult.IncompleteHeader
                ? PacketIssue.Truncated : PacketIssue.Invalid, Protocol.IPv6, SourcePort: 0, DestinationPort: 0, HasPorts: false, Detail: 0, IpVersion: 0),
            UndecodedLlc llc => new(source, destination, LlcIssue(ethernet, llc),
                ethernet.Snap is null ? Protocol.LLC : Protocol.SNAP, SourcePort: 0, DestinationPort: 0, HasPorts: false, Detail: 0, IpVersion: 0),
            _ => new(source, destination, PacketIssue.Unsupported, Protocol.Ethernet, SourcePort: 0, DestinationPort: 0, HasPorts: false, Detail: 0, IpVersion: 0)
        };

        return ethernet.Frame.IsDataTruncated ? summary with { Issue = summary.Issue | PacketIssue.Truncated } : summary;
    }

    private static PacketIssue LlcIssue(DecodedEthernet frame, UndecodedLlc llc) => llc.Reason switch
    {
        LlcOutcome.Empty => PacketIssue.None,
        LlcOutcome.IncompleteLlc or LlcOutcome.IncompleteSnap => frame.HeaderShortage!.ExceedsDeclaredLength
            ? PacketIssue.Invalid : PacketIssue.Truncated,
        _ => PacketIssue.Unsupported
    };

    private static PacketAddress AddressOrMac(PacketAddress address, PacketAddress mac) => address.Kind == AddressKind.None ? mac : address;

    internal static PacketSummary FromIPv4(DecodedIPv4 ip)
    {
        var header = ip.Packet.Header;
        var issue = ip.Packet.IsDatagramComplete ? PacketIssue.None : PacketIssue.Truncated;
        if (ip.Packet.ChecksumStatus == IPv4ChecksumStatus.Mismatch)
            issue |= PacketIssue.Mismatch;
        if (header.ReservedFlag)
            issue |= PacketIssue.Invalid;
        var summary = new PacketSummary(PacketAddress.From(header.Source),
            PacketAddress.From(header.Destination),
            issue, Protocol.IPv4, IpVersion: 4, SourcePort: 0, DestinationPort: 0, HasPorts: false, Detail: 0);

        return WithTransport(summary, ip.Payload.Value);
    }

    internal static PacketSummary FromIPv6(DecodedIPv6 ip)
    {
        var issue = PacketIssue.None;
        foreach (var diagnostic in ip.Diagnostics)
        {
            issue |= diagnostic.Code switch
            {
                IPv6DiagnosticCode.ReassemblyRequired => PacketIssue.None,
                IPv6DiagnosticCode.PayloadTruncated or IPv6DiagnosticCode.HeaderTruncated => PacketIssue.Truncated,
                IPv6DiagnosticCode.EncryptedEsp or IPv6DiagnosticCode.UnsupportedNextHeader => PacketIssue.Unsupported,
                IPv6DiagnosticCode.FinalDestinationUnavailable or IPv6DiagnosticCode.SourceAddressUnavailable =>
                    PacketIssue.ChecksumUnavailable,
                _ => PacketIssue.Invalid
            };
        }
        var summary = new PacketSummary(PacketAddress.From(ip.Header.Source),
            PacketAddress.From(ip.Header.Destination),
            issue, Protocol.IPv6, Detail: (ushort)ip.Extensions.Length, IpVersion: 6, SourcePort: 0, DestinationPort: 0, HasPorts: false);

        return WithTransport(summary, ip.Payload.Value);
    }

    private static PacketSummary WithTransport(PacketSummary summary, object? transport) => transport switch
    {
        TcpParseResult tcp => WithTcp(summary, tcp),
        UdpParseResult udp => WithUdp(summary, udp),
        UnsupportedIpProtocol => summary with { Issue = summary.Issue | PacketIssue.Unsupported },
        _ => summary
    };

    private static PacketSummary WithTcp(PacketSummary summary, TcpParseResult tcp)
    {
        summary = summary with { Protocol = Protocol.Tcp, Detail = 0 };

        return tcp.Value switch
        {
            TcpSegment segment => WithPorts(summary, segment.Header.SourcePort, segment.Header.DestinationPort,
                TcpIssue(segment),
                    MaximumSegmentSize(segment.Options)),
            TcpParseResult.OptionsTruncated(var header, _, _, _) => WithPorts(summary, header.SourcePort, header.DestinationPort,
                PacketIssue.Truncated | PacketIssue.ChecksumUnavailable, 0),
            TcpParseResult.InvalidDataOffset(var header, _, _) =>
                WithPorts(summary, header.SourcePort, header.DestinationPort, PacketIssue.Invalid | PacketIssue.ChecksumUnavailable, 0),
            TcpParseResult.HeaderExceedsSegment(var header, _, _) =>
                WithPorts(summary, header.SourcePort, header.DestinationPort, PacketIssue.Invalid | PacketIssue.ChecksumUnavailable, 0),
            TcpParseResult.HeaderTruncated => summary with { Issue = summary.Issue | PacketIssue.Truncated | PacketIssue.ChecksumUnavailable },
            _ => summary with { Issue = summary.Issue | PacketIssue.Invalid | PacketIssue.ChecksumUnavailable }
        };
    }

    private static PacketIssue TcpIssue(TcpSegment segment)
    {
        var issue = segment.IsComplete ? PacketIssue.None : PacketIssue.Truncated;
        issue |= segment.Checksum.Value switch
        {
            TcpChecksumStatus.Mismatch => PacketIssue.Mismatch,
            TcpChecksumUnavailable => PacketIssue.ChecksumUnavailable,
            _ => PacketIssue.None
        };
        foreach (var option in segment.Options.Items)
        {
            issue |= option.Value.Value switch
            {
                TcpOptionValue.Unknown => PacketIssue.Unknown,
                TcpOptionValue.Invalid { Reason: TcpOptionFailure.CaptureTruncated } => PacketIssue.Truncated,
                TcpOptionValue.Invalid => PacketIssue.Invalid,
                _ => PacketIssue.None
            };
        }

        return issue;
    }

    private static ushort MaximumSegmentSize(TcpOptions options)
    {
        foreach (var option in options.Items)
        {
            if (option.Value.Value is TcpOptionValue.MaximumSegmentSize size)
                return size.Value;
        }

        return 0;
    }

    private static PacketSummary WithUdp(PacketSummary summary, UdpParseResult udp)
    {
        summary = summary with { Protocol = Protocol.Udp };

        return udp.Value switch
        {
            UdpDatagram datagram => WithPorts(summary, datagram.Header.SourcePort, datagram.Header.DestinationPort,
                UdpIssue(datagram), summary.Detail),
            UdpParseResult.InvalidLength(var header, _, _) =>
                WithPorts(summary, header.SourcePort, header.DestinationPort, PacketIssue.Invalid | PacketIssue.ChecksumUnavailable, summary.Detail),
            UdpParseResult.LengthExceedsIpPayload(var header, _, _) =>
                WithPorts(summary, header.SourcePort, header.DestinationPort, PacketIssue.Invalid | PacketIssue.ChecksumUnavailable, summary.Detail),
            UdpParseResult.HeaderTruncated => summary with { Issue = summary.Issue | PacketIssue.Truncated | PacketIssue.ChecksumUnavailable },
            _ => summary with { Issue = summary.Issue | PacketIssue.Invalid | PacketIssue.ChecksumUnavailable }
        };
    }

    private static PacketIssue UdpIssue(UdpDatagram datagram)
    {
        var issue = datagram.IsComplete && datagram.IsSurplusComplete ? PacketIssue.None : PacketIssue.Truncated;

        return issue | (datagram.Checksum.Value switch
        {
            UdpChecksumStatus.Mismatch => PacketIssue.Mismatch,
            UdpChecksumStatus.ZeroNotAllowed => PacketIssue.Invalid,
            UdpChecksumUnavailable => PacketIssue.ChecksumUnavailable,
            _ => PacketIssue.None
        });
    }

    private static PacketSummary WithPorts(PacketSummary summary, ushort source, ushort destination, PacketIssue issue, ushort detail) =>
        summary with { SourcePort = source, DestinationPort = destination, HasPorts = true, Issue = summary.Issue | issue, Detail = detail };

    internal static FragmentSlice? Fragment(ProtocolDecodeResult decoding) => decoding.Value switch
    {
        EthernetDecodeResult
        {
            Value: DecodedEthernet
            {
                PayloadOffset: var start, Payload.Value: IPv4DecodeResult
                { Value: DecodedIPv4 { Payload.Value: IPv4FragmentPayload fragment } ip }
            }
        } =>
            new(ip.Packet.Header.FragmentOffsetBytes, start + ip.Packet.Header.HeaderLength, fragment.Bytes.Length, fragment.MoreFragments, start),
        EthernetDecodeResult { Value: DecodedEthernet { PayloadOffset: var start, Payload.Value: IPv6DecodeResult { Value: DecodedIPv6 ip } } } =>
            IPv6FragmentSlice(ip, start),
        _ => null
    };

    private static FragmentSlice? IPv6FragmentSlice(DecodedIPv6 ip, int ipStart)
    {
        var extension = ip.Extensions.FirstOrDefault(static header => header.Fragment is not null);
        if (extension is not { Fragment: { } fragment } || ip.Capture is not IPv6Payload.KnownLength payload)
            return null;

        var start = extension.Offset + extension.Length;

        return new(fragment.OffsetBytes, ipStart + start,
            Math.Max(0, payload.Bytes.Length - (start - 40)), fragment.MoreFragments, ipStart);
    }
}
