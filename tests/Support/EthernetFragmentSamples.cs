namespace PacketLab.Testing;

internal static class EthernetFragmentSamples
{
    internal static byte[] TaggedSnap(byte[] frame, string tags)
    {
        var length = frame.Length - 14 + 8;
        var headers = Convert.FromHexString($"{tags}{length:X4}AAAA03000000");

        return [.. frame[..12], .. headers, .. frame[12..], 0xca, 0xfe];
    }

    internal static (byte[] First, byte[] Tail) Fragments(int version)
    {
        const string firstPayload = "04D20035001800000102030405060708";
        const string tailPayload = "090A0B0C0D0E0F10";
        const string addresses = "0000000000000000000000000000000100000000000000000000000000000002";
        var first = version == 4
            ? "00000000000000000000000008004500002400012000401100000A0000000B000000" + firstPayload
            : "00000000000000000000000086DD6000000000182C40" + addresses + "1100000100000001" + firstPayload;
        var tail = version == 4
            ? "00000000000000000000000008004500001C00010002401100000A0000000B000000" + tailPayload
            : "00000000000000000000000086DD6000000000102C40" + addresses + "1100001000000001" + tailPayload;

        return (Convert.FromHexString(first), Convert.FromHexString(tail));
    }
}
