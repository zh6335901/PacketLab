using System.Buffers.Binary;

namespace PacketLab.Protocols.Ethernet;

public enum LlcFormat { Information, Supervisory, Unnumbered }

public sealed record LlcHeader
{
    public ReadOnlyMemory<byte> Bytes { get; }
    public int RequiredLength { get; }
    public LlcFormat? Format { get; }
    public byte? Dsap => Bytes.Length >= 1 ? Bytes.Span[0] : null;
    public byte? Ssap => Bytes.Length >= 2 ? Bytes.Span[1] : null;
    public bool? GroupService => Dsap is { } dsap ? (dsap & 1) != 0 : null;
    public bool? Response => Ssap is { } ssap ? (ssap & 1) != 0 : null;
    public ReadOnlyMemory<byte> Control => Bytes.Length > 2 ? Bytes[2..] : default;
    public bool IsSnap => Dsap == 0xaa && Ssap == 0xaa && Format == LlcFormat.Unnumbered && Bytes.Span[2] == 3;

    internal LlcHeader(ReadOnlyMemory<byte> data)
    {
        Format = data.Length < 3 ? null : ControlFormat(data.Span[2]);
        RequiredLength = Format is LlcFormat.Information or LlcFormat.Supervisory ? 4 : 3;
        Bytes = data[..Math.Min(RequiredLength, data.Length)];
    }

    private static LlcFormat ControlFormat(byte first) => (first & 3) switch
    {
        1 => LlcFormat.Supervisory,
        3 => LlcFormat.Unnumbered,
        _ => LlcFormat.Information
    };
}

public sealed record SnapHeader(ReadOnlyMemory<byte> Bytes)
{
    public const int Size = 5;
    public int? Oui => Bytes.Length < 3 ? null : (Bytes.Span[0] << 16) | (Bytes.Span[1] << 8) | Bytes.Span[2];
    public ushort? ProtocolId => Bytes.Length < Size ? null : BinaryPrimitives.ReadUInt16BigEndian(Bytes.Span[3..]);
}

public enum LlcOutcome { Empty, IncompleteLlc, IncompleteSnap, UnsupportedService, UnsupportedOui }

public sealed record UndecodedLlc(LlcOutcome Reason);

public sealed record LlcHeaderShortage(int Offset, int RequiredLength, int AvailableLength, int DeclaredAvailable)
{
    public bool ExceedsDeclaredLength => RequiredLength > DeclaredAvailable;
}
