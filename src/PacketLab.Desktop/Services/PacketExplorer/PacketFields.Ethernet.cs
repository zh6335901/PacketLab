using PacketLab.Desktop.Localization;
using PacketLab.Protocols.Arp;
using PacketLab.Protocols.Ethernet;
using PacketLab.Protocols.IP.IPv4;
using PacketLab.Protocols.IP.IPv6;

namespace PacketLab.Desktop.Services.PacketExplorer;

internal sealed partial class PacketFields
{
    private void Ethernet(EthernetDecodeResult ethernet)
    {
        switch (ethernet.Value)
        {
            case DecodedEthernet decoded:
                var frame = decoded.Frame;
                EthernetHeader(frame);
                if (frame.EtherType is { } type)
                    Add("Ethernet", "EtherType", EtherType(type), frame.FieldOffset, 2);
                else
                    LengthFields(decoded);

                EthernetPayload(decoded);
                AddTrailing(frame.TrailingBytes, frame.DataOffset + frame.ClientData.Length, "IEEE 802.3");
                break;

            case EthernetParseResult.InvalidLengthOrType invalid:
                EthernetHeader(invalid);
                Add("Ethernet", Strings.InvalidLengthType, $"0x{invalid.Value:X4}", invalid.FieldOffset, 2);
                Unparsed(invalid.FieldOffset + 2, invalid.RemainingBytes.Length);
                break;

            case EthernetParseResult.VlanStop stop:
                EthernetHeader(stop);
                if (stop.PendingTpid is { } pending)
                    Add("VLAN", "TPID", $"0x{pending:X4}", stop.FieldOffset, 2);

                var reason = stop.Reason switch
                {
                    VlanStopReason.TagLimit => UIText.Format(Strings.VlanTagLimit, EthernetParser.MaxTags),
                    VlanStopReason.IncompleteTci => "TCI",
                    _ => "Length/Type"
                };
                var location = $"+{stop.Offset} B";
                if (stop.RequiredLength is { } required)
                    location += " · " + UIText.Format(Strings.RequiredAndCapturedBytes, required, stop.AvailableLength);

                Add(Strings.Diagnostics, reason, location);
                Unparsed(stop.Offset, stop.AvailableLength);
                break;

            case EthernetParseResult.IncompleteHeader truncated:
                if (truncated.Destination is { } destination)
                    Add("Ethernet", Strings.DestinationMac, destination.ToString(), 0, 6);
                if (truncated.Source is { } source)
                    Add("Ethernet", Strings.SourceMac, source.ToString(), 6, 6);

                Add("Ethernet", Strings.TruncatedHeader, UIText.Format(Strings.EthernetRequiredBytes, truncated.CapturedLength));
                break;
        }
    }

    private void EthernetHeader(EthernetHeader frame)
    {
        Add("Ethernet", Strings.DestinationMac, frame.Destination.ToString(), 0, 6);
        Add("Ethernet", Strings.SourceMac, frame.Source.ToString(), 6, 6);
        for (var i = 0; i < frame.Tags.Length; i++)
        {
            var tag = frame.Tags[i];
            var offset = 12 + i * 4;
            var tciStart = offset + 2;
            var kind = tag.Tpid == 0x8100 ? "C-Tag" : "S-Tag";
            var layer = $"{kind} · {i + 1}";
            Add(layer, "TPID", $"0x{tag.Tpid:X4}", offset, 2);
            Add(layer, "TCI", $"0x{tag.Tci:X4}", tciStart, 2);
            Add(layer, "PCP", tag.Pcp.ToString(), tciStart, 1);
            Add(layer, "DEI", Bit(tag.Dei), tciStart, 1);
            var vid = tag.VidKind switch
            {
                VlanIdKind.PriorityTag => Strings.PriorityTag,
                VlanIdKind.Reserved => Strings.ReservedVid,
                _ => tag.Vid.ToString()
            };
            Add(layer, "VID", vid, tciStart, 2);
        }
    }

    private void LengthFields(DecodedEthernet decoded)
    {
        var frame = decoded.Frame;
        Add("Ethernet", Strings.IeeeLength, Size(frame.LengthOrType), frame.FieldOffset, 2);
        if (frame.IsDataTruncated)
            Add("Ethernet", Strings.PacketTruncated, UIText.Format(Strings.RequiredAndCapturedBytes, frame.LengthOrType, frame.ClientData.Length));
        if (decoded.Llc is not { } llc)
            return;

        var start = frame.DataOffset;
        if (llc.Dsap is { } dsap)
            Add("LLC", "DSAP (I/G)", $"0x{dsap:X2} · {Bit(llc.GroupService == true)}", start, 1);
        if (llc.Ssap is { } ssap)
            Add("LLC", "SSAP (C/R)", $"0x{ssap:X2} · {Bit(llc.Response == true)}", start + 1, 1);
        if (!llc.Control.IsEmpty)
        {
            var format = llc.Format switch { LlcFormat.Information => "I", LlcFormat.Supervisory => "S", _ => "U" };
            var control = Convert.ToHexString(llc.Control.Span);
            Add("LLC", "Control", $"{control} · {format}", start + 2, llc.Control.Length);
        }
        if (decoded.Snap is { } snap)
        {
            var ouiStart = start + llc.Bytes.Length;
            if (snap.Oui is { } oui)
                Add("SNAP", "OUI", $"{oui:X6}", ouiStart, 3);
            if (snap.ProtocolId is { } pid)
            {
                var label = snap.Oui == 0 ? EtherType(pid) : $"0x{pid:X4}";
                Add("SNAP", "PID", label, ouiStart + 3, 2);
            }
        }
    }

    private void EthernetPayload(DecodedEthernet decoded)
    {
        var start = decoded.PayloadOffset;
        switch (decoded.Payload.Value)
        {
            case ArpParseResult arp:
                Arp(arp, start);
                break;

            case IPv4DecodeResult ip:
                IPv4(ip, start);
                break;

            case IPv6DecodeResult ip:
                IPv6(ip, start);
                break;

            case UndecodedLlc llc:
                var layer = decoded.Snap is null ? "LLC" : "SNAP";
                if (decoded.HeaderShortage is { } shortage)
                {
                    var reason = shortage.ExceedsDeclaredLength ? Strings.ExceedsDeclaredLength : Strings.TruncatedHeader;
                    var detail = UIText.Format(Strings.RequiredAndCapturedBytes, shortage.RequiredLength, shortage.AvailableLength);
                    Add(layer, reason, $"+{shortage.Offset} B · {detail}", shortage.Offset, shortage.AvailableLength);
                }
                else if (llc.Reason != LlcOutcome.Empty)
                    Add(layer, Strings.Unsupported, llc.Reason == LlcOutcome.UnsupportedOui ? "OUI" : "DSAP / SSAP / Control");

                Unparsed(start, decoded.PayloadBytes.Length);
                break;

            case UnsupportedEtherType unknown:
                Unparsed(start, unknown.Bytes.Length);
                break;
        }
    }

    private void Unparsed(int start, int count)
    {
        if (count > 0)
            Add(Strings.Payload, Strings.UnparsedPayload, Size(count), start, count);
    }
}
