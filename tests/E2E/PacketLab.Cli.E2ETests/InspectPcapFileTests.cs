using static PacketLab.Cli.E2ETests.CliProcess;

namespace PacketLab.Cli.E2ETests;

public class InspectPcapFileTests
{
    [Test]
    [Arguments("Pcap", "ethernet-vlan-little.pcap")]
    [Arguments("Pcap", "ethernet-vlan-big.pcap")]
    [Arguments("PcapNg", "ethernet-vlan.pcapng")]
    public async Task Inspect_reports_the_same_wire_fields_across_capture_formats(string directory, string sample)
    {
        var result = await Run("pcap", "inspect", Path.Combine(AppContext.BaseDirectory, "TestData", directory, sample));

        await Assert.That(result.ExitCode).IsEqualTo(0);
        await Assert.That(result.Output).Contains("Incomplete Length/Type at offset 16: expected 2 bytes, captured 1");
        await Assert.That(result.Output).Contains("S-Tag TPID 0x88A8 TCI 0x0064 PCP 0 DEI 0 VID 100 C-Tag TPID 0x8100 TCI 0xB02A PCP 5 DEI 1 VID 42");
        await Assert.That(result.Output).Contains("IEEE 802.3 length 28, captured 28; LLC DSAP 0xAA (group 0) SSAP 0xAA (response 0) Control 03 (Unnumbered); SNAP OUI 000000 PID 0x0800 (IPv4)");
        await Assert.That(result.Output).Contains("trailing 2 bytes");
        await Assert.That(result.Output).Contains("VID 0 (priority tag)");
        await Assert.That(result.Output).Contains("VID 4095 (reserved)");
        await Assert.That(result.Output).Contains("unsupported LLC service");
    }

    [Test]
    [Arguments("ethernet-little", "ethernet", 0)]
    [Arguments("ethernet-big", "ethernet", 0)]
    [Arguments("arp-little", "arp", 0)]
    [Arguments("arp-big", "arp", 0)]
    [Arguments("arp-variants", "arp-variants", 0)]
    [Arguments("arp-truncated", "arp-truncated", 0)]
    [Arguments("ipv4-mixed", "ipv4-mixed", 0)]
    [Arguments("ipv6-little", "ipv6-mixed", 0)]
    [Arguments("ipv6-big", "ipv6-mixed", 0)]
    [Arguments("ipv6-extensions-little", "ipv6-extensions", 0)]
    [Arguments("ipv6-extensions-big", "ipv6-extensions", 0)]
    [Arguments("udp-little", "udp", 0)]
    [Arguments("udp-big", "udp", 0)]
    [Arguments("tcp-little", "tcp", 0)]
    [Arguments("tcp-big", "tcp", 0)]
    [Arguments("ip-reassembly-little", "ip-reassembly", 0)]
    [Arguments("ip-reassembly-big", "ip-reassembly", 0)]
    [Arguments("record-truncated", "record-truncated", 1)]
    [Arguments("unsupported-link", "unsupported-link", 1)]
    public async Task Inspect_matches_expected_file_output(string sample, string expectation, int exitCode)
    {
        // Arrange
        var expected = Path.Combine(AppContext.BaseDirectory, "Expected", expectation);

        // Act
        var result = await Run("pcap", "inspect", Path.Combine(AppContext.BaseDirectory, "TestData", "Pcap", sample + ".pcap"));

        // Assert
        await Assert.That(result.ExitCode).IsEqualTo(exitCode);
        await Assert.That(result.Output.ReplaceLineEndings("\n")).IsEqualTo(File.ReadAllText(expected + ".stdout.txt").ReplaceLineEndings("\n"));
        await Assert.That(result.Error.ReplaceLineEndings("\n")).IsEqualTo(File.ReadAllText(expected + ".stderr.txt").ReplaceLineEndings("\n"));
    }
}
