namespace PacketLab.Protocols.IP.Reassembly;

internal sealed class IpDatagramAssembly(IpFragment firstFragment, long id, ulong startTime, IpReassemblyOptions options)
{
    private BufferState state = new Collecting();
    private byte NextHeader { get; } = firstFragment.NextHeader;
    internal IpDatagramKey Key { get; } = firstFragment.Key;
    internal long Id { get; } = id;
    internal ulong StartTime { get; } = startTime;
    internal bool IsPending => state is Collecting;
    internal int BufferedBytes => state is Collecting buffer ? buffer.Bytes : 0;

    internal IpReassemblyUpdate AcceptAtomic(IpFragment fragment)
    {
        if (Validate(fragment) is { } invalid)
            return Event(invalid.Status, invalid.Code, packet: null);

        var packet = fragment.Reassemble(fragment.Prefix, fragment.Bytes.Span, congestionExperienced: false);

        return Event(IpReassemblyStatus.Atomic, IpReassemblyDiagnosticCode.AtomicFragment, packet);
    }

    internal IpReassemblyUpdate Accept(IpFragment fragment, int availableBytes)
    {
        if (state is Discarded discarded)
            return Event(discarded.Status, IpReassemblyDiagnosticCode.AlreadyDiscarded, packet: null);

        var buffer = state is Collecting collecting ? collecting : throw new InvalidOperationException();
        if (ValidateForDatagram(buffer, fragment) is { } failure)
            return Fail(failure.Status, failure.Code);

        var end = fragment.Offset + fragment.Bytes.Length;
        foreach (var part in buffer.Parts)
        {
            if (part.Offset >= end || part.Offset + part.Bytes.Length <= fragment.Offset)
                continue;
            if (part.Offset == fragment.Offset && part.More == fragment.More &&
                part.Bytes.AsSpan().SequenceEqual(fragment.Bytes.Span))
            {
                return Event(IpReassemblyStatus.Duplicate, IpReassemblyDiagnosticCode.DuplicateIgnored, packet: null);
            }

            return Fail(IpReassemblyStatus.Conflict, IpReassemblyDiagnosticCode.OverlapDiscarded);
        }

        if (BufferFragment(buffer, fragment, end, availableBytes) is { } limit)
            return Fail(limit.Status, limit.Code);

        return CompleteOrWait(buffer, fragment);
    }

    private IpReassemblyUpdate CompleteOrWait(Collecting buffer, IpFragment fragment)
    {
        if (buffer.First is FirstHeader { Bytes: var first } && buffer.Length is FinalLength { Value: var total })
        {
            var ipLength = first.Length + total;
            if (ipLength > (Key.Version == 4 ? 65535 : 65575))
                return Fail(IpReassemblyStatus.Invalid, IpReassemblyDiagnosticCode.IpLengthLimit);
            if (ipLength > options.MaxDatagramBytes)
                return Fail(IpReassemblyStatus.ResourceLimit, IpReassemblyDiagnosticCode.DatagramByteLimit);
            // Accepted parts cannot overlap or exceed the final length, so equal byte counts prove coverage.
            if (buffer.PayloadBytes == total)
            {
                var payload = new byte[total];
                foreach (var part in buffer.Parts)
                    part.Bytes.CopyTo(payload, part.Offset);
                var packet = fragment.Reassemble(first, payload, (buffer.EcnCodepoints & 0b1000) != 0);

                return Event(IpReassemblyStatus.Complete, IpReassemblyDiagnosticCode.CompleteCoverage, packet);
            }
        }

        return Event(IpReassemblyStatus.Pending, IpReassemblyDiagnosticCode.AwaitingFragments, packet: null);
    }

    private (IpReassemblyStatus Status, IpReassemblyDiagnosticCode Code)? ValidateForDatagram(
        Collecting buffer, IpFragment fragment)
    {
        if (Validate(fragment) is { } failure)
            return failure;
        if (NextHeader != fragment.NextHeader || !Compatible(buffer, fragment))
            return (IpReassemblyStatus.Conflict, IpReassemblyDiagnosticCode.IncompatibleHeaders);

        if (Key.Version == 4)
        {
            // RFC 3168 §5.3: even duplicate fragments may carry a new CE marking.
            buffer.EcnCodepoints |= 1 << (fragment.Prefix.Span[1] & 3);
            if ((buffer.EcnCodepoints & 0b1001) == 0b1001)
                return (IpReassemblyStatus.Conflict, IpReassemblyDiagnosticCode.IncompatibleEcn);
        }
        var end = fragment.Offset + fragment.Bytes.Length;
        if (ConflictsWithFinalLength(buffer, end, fragment.More))
            return (IpReassemblyStatus.Conflict, IpReassemblyDiagnosticCode.InconsistentFinalLength);

        return null;
    }

    private (IpReassemblyStatus Status, IpReassemblyDiagnosticCode Code)? BufferFragment(
        Collecting buffer, IpFragment fragment, int end, int availableBytes)
    {
        if (buffer.Parts.Count >= options.MaxFragmentsPerDatagram)
            return (IpReassemblyStatus.ResourceLimit, IpReassemblyDiagnosticCode.FragmentCountLimit);

        var prefixBytes = buffer.Context is null ? fragment.Prefix.Length : 0;
        // Preserve the offset-zero header independently; it supplies the reconstructed IP context.
        var firstBytes = fragment.Offset == 0 ? fragment.Prefix.Length : 0;
        var needed = fragment.Bytes.Length + prefixBytes + firstBytes;
        if (needed > availableBytes)
            return (IpReassemblyStatus.ResourceLimit, IpReassemblyDiagnosticCode.BufferLimit);

        buffer.Context ??= fragment.Prefix.ToArray();
        if (fragment.Offset == 0)
            buffer.First = new FirstHeader(fragment.Prefix.ToArray());
        buffer.Parts.Add(new(fragment.Offset, fragment.More, fragment.Bytes.ToArray()));
        buffer.PayloadBytes += fragment.Bytes.Length;
        buffer.Bytes += needed;
        if (!fragment.More)
            buffer.Length = new FinalLength(end);

        return null;
    }

    private static bool ConflictsWithFinalLength(Collecting buffer, int end, bool more)
    {
        if (buffer.Length is FinalLength final && (more ? end >= final.Value : end != final.Value))
            return true;

        if (!more)
        {
            foreach (var part in buffer.Parts)
            {
                var partEnd = part.Offset + part.Bytes.Length;
                if (partEnd > end || (partEnd == end && part.More))
                    return true;
            }
        }

        return false;
    }

    private (IpReassemblyStatus Status, IpReassemblyDiagnosticCode Code)? Validate(IpFragment fragment)
    {
        if (fragment.InvalidReason is { } invalid)
            return (IpReassemblyStatus.Invalid, invalid);
        if (fragment.Bytes.Length != fragment.DeclaredLength)
            return (IpReassemblyStatus.Truncated, IpReassemblyDiagnosticCode.TruncatedPayload);
        if ((!fragment.IsAtomic && fragment.Bytes.Length == 0) || (fragment.More && fragment.Bytes.Length % 8 != 0))
            return (IpReassemblyStatus.Invalid, IpReassemblyDiagnosticCode.InvalidLengthOrAlignment);

        var size = (long)fragment.Offset + fragment.DeclaredLength + fragment.Prefix.Length;
        if (size > (fragment.Key.Version == 4 ? 65535 : 65575))
            return (IpReassemblyStatus.Invalid, IpReassemblyDiagnosticCode.RangeExceedsIpLength);
        if (size > options.MaxDatagramBytes)
            return (IpReassemblyStatus.ResourceLimit, IpReassemblyDiagnosticCode.DatagramByteLimit);

        return null;
    }

    private static bool Compatible(Collecting buffer, IpFragment fragment)
    {
        if (buffer.Context is not { } context)
            return true;
        if (fragment.Key.Version == 6)
        {
            // Payload length and hop limit may differ, but extension layout and context must agree.
            return context.Length == fragment.Prefix.Length &&
                context.AsSpan(0, 4).SequenceEqual(fragment.Prefix.Span.Slice(0, 4)) &&
                context[6] == fragment.Prefix.Span[6] &&
                context.AsSpan(40).SequenceEqual(fragment.Prefix.Span[40..]);
        }

        // IPv4 copied options may legitimately differ between first and subsequent fragments.
        return fragment.Offset != 0 || buffer.First is not FirstHeader { Bytes: var first } ||
            (first.Length == fragment.Prefix.Length && first.AsSpan(20).SequenceEqual(fragment.Prefix.Span[20..]));
    }

    internal IpReassemblyUpdate Discard() =>
        Fail(IpReassemblyStatus.Discarded, IpReassemblyDiagnosticCode.DiscardedByCaller);

    private IpReassemblyUpdate Fail(IpReassemblyStatus status, IpReassemblyDiagnosticCode code)
    {
        // Keep the failed identity until expiry so later fragments cannot revive it.
        state = new Discarded(status);

        return Event(status, code, packet: null);
    }

    internal IpReassemblyUpdate Event(IpReassemblyStatus status, IpReassemblyDiagnosticCode code,
        ReassembledIpPacket? packet)
    {
        IpReassemblyOutcome outcome = packet switch
        {
            null => new IpReassemblyDiagnostic(status),
            _ when status == IpReassemblyStatus.Atomic => new IpReassemblyAtomic(packet),
            _ => new IpReassemblyComplete(packet)
        };

        return new(Id, Key.Version, Key.Identification, code.Detail(), outcome) { DiagnosticCode = code };
    }

    private sealed record Part(int Offset, bool More, byte[] Bytes);
    private union BufferState(Collecting, Discarded);
    private sealed record Discarded(IpReassemblyStatus Status);
    private union FirstHeaderState(MissingFirstHeader, FirstHeader);
    private sealed record MissingFirstHeader;
    private sealed record FirstHeader(byte[] Bytes);
    private union LengthState(UnknownLength, FinalLength);
    private sealed record UnknownLength;
    private sealed record FinalLength(int Value);
    private sealed class Collecting
    {
        internal int EcnCodepoints { get; set; }
        internal List<Part> Parts { get; } = [];
        internal byte[]? Context { get; set; }
        internal FirstHeaderState First { get; set; } = new MissingFirstHeader();
        internal LengthState Length { get; set; } = new UnknownLength();
        internal int PayloadBytes { get; set; }
        internal int Bytes { get; set; }
    }
}
