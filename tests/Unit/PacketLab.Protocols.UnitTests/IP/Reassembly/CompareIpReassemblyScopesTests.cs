using FsCheck;
using FsCheck.Fluent;
using PacketLab.Protocols.IP.Reassembly;

namespace PacketLab.Protocols.UnitTests.IP.Reassembly;

public class CompareIpReassemblyScopesTests
{
    [Test]
    public async Task An_empty_vlan_stack_matches_the_default_scope()
    {
        var scopes = new HashSet<IpReassemblyScope> { default };

        await Assert.That(scopes.Contains(new IpReassemblyScope([]))).IsTrue();
    }

    [Test]
    public async Task A_priority_tag_is_distinct_from_an_untagged_frame()
    {
        var tagged = new IpReassemblyScope([new(0x8100, 0)]);

        await Assert.That(tagged).IsNotEqualTo(default(IpReassemblyScope));
    }

    [Test]
    [Arguments(0x88A8, 42)]
    [Arguments(0x8100, 43)]
    public async Task Equality_checks_the_inner_TPID_and_VID_even_when_the_outer_tag_matches(int tpid, int vid)
    {
        var first = new IpReassemblyScope([new(0x88A8, 100), new(0x8100, 42)]);
        var other = new IpReassemblyScope([new(0x88A8, 100), new((ushort)tpid, (ushort)vid)]);

        await Assert.That(first).IsNotEqualTo(other);
    }

    [Test]
    public void PCP_and_DEI_changes_preserve_scope_lookups() =>
        Prop.ForAll((DoNotSize<ushort> outer, DoNotSize<ushort> inner) =>
        {
            var original = new IpReassemblyScope([new(0x88A8, 100), new(0x8100, 42)]);
            var remarked = new IpReassemblyScope([
                new(0x88A8, (ushort)((outer.Item & 0xF000) | 100)),
                new(0x8100, (ushort)((inner.Item & 0xF000) | 42))]);
            var scopes = new HashSet<IpReassemblyScope> { original };

            return scopes.Contains(remarked);
        }).Check(Config.QuickThrowOnFailure);
}
