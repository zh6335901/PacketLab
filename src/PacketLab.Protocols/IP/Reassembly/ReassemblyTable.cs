using System.Collections.Immutable;

namespace PacketLab.Protocols.IP.Reassembly;

public sealed class ReassemblyTable<TKey> : IDisposable where TKey : notnull
{
    private readonly Dictionary<TKey, IpDatagramAssembly> datagrams = [];
    private readonly IpReassemblyOptions options;
    private ulong clock;
    private ulong oldestStartTime;
    private int bufferedBytes;
    private long nextId;
    private bool disposed;

    public ReassemblyTable(IpReassemblyOptions options) =>
        this.options = options ?? throw new ArgumentNullException(nameof(options));

    public long? FindDatagram(TKey key)
    {
        ThrowIfDisposed();

        return datagrams.TryGetValue(key, out var state) ? state.Id : null;
    }

    public IpReassemblyUpdate Add(TKey key, IpFragment fragment)
    {
        ThrowIfDisposed();
        var datagramId = ++nextId;
        if (fragment.IsAtomic)
        {
            var atomic = new IpDatagramAssembly(fragment, datagramId, clock, options);

            return atomic.AcceptAtomic(fragment);
        }

        if (!datagrams.TryGetValue(key, out var state))
        {
            state = new IpDatagramAssembly(fragment, datagramId, clock, options);
            if (datagrams.Count >= options.MaxDatagrams)
                return state.Event(IpReassemblyStatus.ResourceLimit, IpReassemblyDiagnosticCode.DatagramTableLimit, packet: null);

            // Starts are monotonic. Removing the oldest entry can only cause an extra early scan.
            if (datagrams.Count == 0)
                oldestStartTime = clock;
            datagrams.Add(key, state);
        }
        else if (state.Key != fragment.Key)
            throw new ArgumentException("The table key must distinguish different IP datagrams.", nameof(key));

        var previousBytes = state.BufferedBytes;
        var update = state.Accept(fragment, options.MaxBufferedBytes - bufferedBytes);
        bufferedBytes += state.BufferedBytes - previousBytes;
        if (update.Status == IpReassemblyStatus.Complete)
            Remove(key, state);

        return update;
    }

    // A monotonic high-water mark makes reordered input timestamps safe.
    public void AdvanceTime(ulong nanoseconds)
    {
        ThrowIfDisposed();
        clock = Math.Max(clock, nanoseconds);
    }

    public ImmutableArray<IpReassemblyUpdate> Expire()
    {
        ThrowIfDisposed();
        if (datagrams.Count == 0)
            return [];

        var timeout = (ulong)options.TimeoutSeconds * 1_000_000_000UL;

        return clock - oldestStartTime < timeout ? [] : ExpireDatagrams(timeout);
    }

    private ImmutableArray<IpReassemblyUpdate> ExpireDatagrams(ulong timeout)
    {
        var nextOldest = clock;
        ImmutableArray<IpReassemblyUpdate>.Builder? events = null;
        // Dictionary.Remove preserves enumeration on .NET Core 3.0 and later.
        foreach (var (key, state) in datagrams)
        {
            if (clock - state.StartTime < timeout)
            {
                nextOldest = Math.Min(nextOldest, state.StartTime);
                continue;
            }

            (events ??= ImmutableArray.CreateBuilder<IpReassemblyUpdate>())
                .Add(state.Event(IpReassemblyStatus.Expired, IpReassemblyDiagnosticCode.TimedOut, packet: null));
            Remove(key, state);
        }
        oldestStartTime = nextOldest;

        return events?.ToImmutable() ?? [];
    }

    // Hosts may expire state according to their own input/lifecycle policy.
    public IpReassemblyUpdate? Expire(long datagramId)
    {
        ThrowIfDisposed();
        foreach (var (key, state) in datagrams)
        {
            if (state.Id != datagramId)
                continue;

            var result = state.Event(IpReassemblyStatus.Expired, IpReassemblyDiagnosticCode.ExpiredByCaller, packet: null);
            Remove(key, state);

            return result;
        }

        return null;
    }

    public IpReassemblyUpdate? Discard(long datagramId)
    {
        ThrowIfDisposed();
        var state = datagrams.Values.FirstOrDefault(x => x.Id == datagramId);
        if (state is null)
            return null;

        bufferedBytes -= state.BufferedBytes;

        return state.Discard();
    }

    public bool IsRetained(long datagramId) => datagrams.Values.Any(x => x.Id == datagramId);

    public ImmutableArray<IpReassemblyUpdate> Finish()
    {
        ThrowIfDisposed();
        var events = datagrams.Values.Where(x => x.IsPending)
            .Select(x => x.Event(IpReassemblyStatus.Incomplete, IpReassemblyDiagnosticCode.MissingFragments, packet: null)).ToImmutableArray();
        datagrams.Clear();
        bufferedBytes = 0;

        return events;
    }

    public void Dispose()
    {
        datagrams.Clear();
        bufferedBytes = 0;
        disposed = true;
    }

    internal void ThrowIfDisposed() => ObjectDisposedException.ThrowIf(disposed, this);

    private void Remove(TKey key, IpDatagramAssembly state)
    {
        bufferedBytes -= state.BufferedBytes;
        datagrams.Remove(key);
    }
}
