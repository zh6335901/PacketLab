using System.Collections.Immutable;
using PacketLab.Protocols.Ethernet;

namespace PacketLab.Analysis.IpReassembly;

internal readonly record struct VlanStackKey
{
    private readonly ImmutableArray<VlanTag> tags;

    internal static VlanStackKey Untagged => new([]);

    internal VlanStackKey(ImmutableArray<VlanTag> tags) => this.tags = tags;

    public bool Equals(VlanStackKey other)
    {
        var left = tags.AsSpan();
        var right = other.tags.AsSpan();
        if (left.Length != right.Length)
            return false;

        for (var i = 0; i < left.Length; i++)
        {
            if (Identity(left[i]) != Identity(right[i]))
                return false;
        }

        return true;
    }

    public override int GetHashCode()
    {
        var hash = new HashCode();
        foreach (var tag in tags.AsSpan())
            hash.Add(Identity(tag));

        return hash.ToHashCode();
    }

    private static (ushort Tpid, int Vid) Identity(VlanTag tag) => (tag.Tpid, tag.Vid);
}
