using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Input;
using PacketLab.Desktop.Controls.PacketExplorer;
using PacketLab.Desktop.Localization;
using PacketLab.Desktop.Models.PacketExplorer;
using PacketLab.Desktop.ViewModels.PacketExplorer;
using static PacketLab.Desktop.E2ETests.ExplorerTestHost;
using static PacketLab.Desktop.E2ETests.Fixtures.CaptureFiles;

namespace PacketLab.Desktop.E2ETests.PacketExplorer;

public sealed class InspectFragmentsTests
{
    [Test]
    public async Task Selecting_reassembled_bytes_preserves_the_capture_record_and_reveals_the_field()
    {
        var result = await WithExplorer(async window =>
        {
            await SelectFixtureFragment(window);
            await WaitFor(() => FindRecordBytes(window, 5) is not null);
            SaveFrame(window, "app-main");
            Click(window, GetById<Button>(window, "ToggleFullBytes"));
            await WaitFor(() => FindById<Button>(window, "ReassembledByteSource") is not null);
            SaveFrame(window, "app-expanded");

            Click(window, GetById<Button>(window, "ReassembledByteSource"));
            await WaitFor(() => FindById<HexView>(window, "ReassembledEvidenceBytes") is not null &&
                FindById<TextBlock>(window, "SelectedFieldValue") is not null);
            var selection = (ByteSelection)GetById<ContentControl>(window, "ByteSelectionDetails").Content!;

            return (Record: IsRecordSelected(window, 5), Range: selection.Field?.Range,
                Value: GetById<TextBlock>(window, "SelectedFieldValue").Text);
        });

        await Assert.That(result.Record).IsTrue();
        await Assert.That(result.Range).IsEqualTo(new ByteRange(0x0016, 2));
        await Assert.That(result.Value).IsEqualTo("53");
    }

    [Test]
    public async Task A_middle_fragment_that_completes_reassembly_is_labeled_as_middle()
    {
        var file = Path.GetTempFileName();
        try
        {
            WriteOutOfOrderIpv6Capture(file);
            var result = await WithExplorer(async window =>
            {
                await WaitFor(() => FindRow(window, 3) is not null);
                Click(window, FindRow(window, 3)!);
                await WaitFor(() => IsRecordSelected(window, 3) && FindRecordBytes(window, 3) is not null);

                var row = FindRow(window, 3)!;
                var rowTitle = GetById<TextBlock>(row, "CaptureRecordTitle");
                var selectedTitle = GetById<TextBlock>(window, "SelectedRecordTitle");

                return (Row: rowTitle.Text, Details: selectedTitle.Text, FragmentType: Strings.MiddleFragment);
            }, file);

            await Assert.That(result.Row).Contains(result.FragmentType);
            await Assert.That(result.Details).Contains(result.FragmentType);
        }
        finally
        {
            File.Delete(file);
        }
    }

    [Test]
    public async Task Clicking_a_coverage_byte_reports_its_frame_and_reassembled_offsets()
    {
        var result = await WithExplorer(async window =>
        {
            await SelectFixtureFragment(window);
            await WaitFor(() => FindRecordBytes(window, 5) is not null);
            var map = GetById<Control>(window, "FragmentCoverage");

            Click(window, map, FindCoverageByte(window, map, "#005", "0x0022"));
            await WaitFor(() => FindById<TextBlock>(window, "FragmentByteLocation") is not null);
            var selection = (ByteSelection)GetById<ContentControl>(window, "ByteSelectionDetails").Content!;

            return (selection.Exact, selection.Payload, Location: GetById<TextBlock>(window, "FragmentByteLocation").Text);
        });

        await Assert.That(result.Exact).IsEqualTo(0x0022);
        await Assert.That(result.Payload).IsEqualTo(0);
        await Assert.That(result.Location).Contains("#005");
        await Assert.That(result.Location).Contains("0x0022");
        await Assert.That(result.Location).Contains("0x0014");
        await Assert.That(result.Location).EndsWith("04");
    }

    private static Point FindCoverageByte(Window window, Control map, string frame, string offset)
    {
        // The matrix paints all bytes on one surface. Locate the cell by its hover information.
        for (var x = 0; x < map.Bounds.Width; x += 8)
        for (var y = 0; y < map.Bounds.Height; y += 8)
        {
            var point = new Point(x, y);
            window.MouseMove(map.TranslatePoint(point, window)!.Value);
            if (ToolTip.GetTip(map) is string tip && tip.Contains(frame) && tip.Contains(offset))
                return point;
        }

        throw new InvalidOperationException($"No coverage cell for {frame} at {offset}.");
    }

    [Test]
    [Arguments(4, 0x0032, 0x0014, 0x0024, 0x001C)]
    [Arguments(6, 0x004E, 0x0028, 0x0038, 0x0030)]
    public async Task Tagged_snap_coverage_maps_frame_bytes_to_the_reassembled_IP_packet(
        int version, int frameStart, int firstInIp, int tailInIp, int udpPayloadStart)
    {
        var file = Path.GetTempFileName();
        try
        {
            WriteTaggedSnapFragments(file, version);
            var result = await WithExplorer(async window =>
            {
                await WaitFor(() => FindRecordBytes(window, 1) is not null &&
                    FindById<CoverageMatrix>(window, "FragmentCoverage") is not null);
                var map = GetById<CoverageMatrix>(window, "FragmentCoverage");
                ByteSelection Selection() => (ByteSelection)GetById<ContentControl>(window, "ByteSelectionDetails").Content!;

                map.Focus();
                window.KeyPress(Key.Right, RawInputModifiers.None, PhysicalKey.ArrowRight, null);
                await WaitFor(() => FindById<TextBlock>(window, "FragmentByteLocation") is not null);
                var first = Selection();
                window.KeyPress(Key.Down, RawInputModifiers.None, PhysicalKey.ArrowDown, null);
                await WaitFor(() => FindRecordBytes(window, 2) is not null);
                var tail = Selection();
                window.KeyPress(Key.Down, RawInputModifiers.None, PhysicalKey.ArrowDown, null);
                await WaitFor(() => FindById<HexView>(window, "ReassembledEvidenceBytes") is not null);

                return (First: first, Tail: tail, Reassembled: Selection(),
                    Location: GetById<TextBlock>(window, "FragmentByteLocation").Text);
            }, file, culture: "en-US");

            await Assert.That(result.First.Exact).IsEqualTo(frameStart);
            await Assert.That(result.First.Payload).IsEqualTo(0);
            await Assert.That(result.First.Location).Contains($"#001 0x{frameStart:X4}");
            await Assert.That(result.First.Location).Contains($"Reassembled IP 0x{firstInIp:X4}");
            await Assert.That(result.First.Location).EndsWith("04");
            await Assert.That(result.Tail.Exact).IsEqualTo(frameStart);
            await Assert.That(result.Tail.Payload).IsEqualTo(16);
            await Assert.That(result.Tail.Location).Contains($"Reassembled IP 0x{tailInIp:X4}");
            await Assert.That(result.Reassembled.Exact).IsEqualTo(tailInIp);
            await Assert.That(result.Reassembled.Field?.Range).IsEqualTo(new ByteRange(udpPayloadStart, 16));
            await Assert.That(result.Reassembled.Payload).IsEqualTo(16);
            await Assert.That(result.Location).Contains($"#002 0x{frameStart:X4}");
            await Assert.That(result.Location).Contains($"Reassembled IP 0x{tailInIp:X4}");
            await Assert.That(result.Location).EndsWith("09");
        }
        finally
        {
            File.Delete(file);
        }
    }

    [Test]
    public async Task Overlapping_ipv6_fragments_display_the_conflict_without_a_derived_datagram()
    {
        var result = await WithExplorer(async window =>
        {
            await WaitFor(() => FindRow(window, 12) is not null);
            Click(window, FindRow(window, 12)!);
            await WaitFor(() => IsRecordSelected(window, 12) &&
                FindById<TextBlock>(window, "FragmentCoverageSummary") is not null);
            SaveFrame(window, "app-overlap");
            var message = GetById<TextBlock>(window, "FragmentCoverageSummary").Text;
            Click(window, GetById<Button>(window, "ToggleFullBytes"));
            await WaitFor(() => FindById<Button>(window, "RecordByteSource-12") is not null);

            return (Message: message, Derived: FindById<Button>(window, "ReassembledByteSource") is not null);
        });

        await Assert.That(result.Message).Contains("8–15");
        await Assert.That(result.Derived).IsFalse();
    }

    [Test]
    [Arguments((ushort)8)]
    [Arguments((ushort)16)]
    public async Task Incompatible_ipv6_headers_show_the_header_conflict_in_the_record_and_coverage(ushort tailOffset)
    {
        var file = Path.GetTempFileName();
        try
        {
            WriteIpv6HeaderConflictCapture(file, tailOffset);
            var result = await WithExplorer(async window =>
            {
                await WaitFor(() => FindRow(window, 2) is not null);
                Click(window, FindRow(window, 2)!);
                await WaitFor(() => IsRecordSelected(window, 2) &&
                    FindById<TextBlock>(window, "FragmentCoverageSummary") is not null);

                return (Explanation: GetById<TextBlock>(window, "RecordExplanation").Text,
                    Coverage: GetById<TextBlock>(window, "FragmentCoverageSummary").Text,
                    Diagnostic: Strings.ReassemblyIncompatibleHeaders,
                    VisibleText: ReadText(window).ToArray(),
                    FirstOverlapTitle: UIText.Format(Strings.OverlapFirstFragment, "IPv6"),
                    ConflictOverlapTitle: UIText.Format(Strings.FragmentOverlap, "IPv6"));
            }, file);

            await Assert.That(result.Explanation).Contains(result.Diagnostic);
            await Assert.That(result.Coverage).Contains(result.Diagnostic);
            await Assert.That(result.VisibleText).DoesNotContain(result.FirstOverlapTitle);
            await Assert.That(result.VisibleText).DoesNotContain(result.ConflictOverlapTitle);
        }
        finally
        {
            File.Delete(file);
        }
    }
}
