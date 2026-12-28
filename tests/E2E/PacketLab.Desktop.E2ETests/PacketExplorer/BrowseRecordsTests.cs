using System.Diagnostics;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Input;
using static PacketLab.Desktop.E2ETests.ExplorerTestHost;
using static PacketLab.Desktop.E2ETests.Fixtures.CaptureFiles;

namespace PacketLab.Desktop.E2ETests.PacketExplorer;

public sealed class BrowseRecordsTests
{
    [Test]
    public async Task Wide_workbench_fills_the_area_beside_navigation_with_even_margins()
    {
        var result = await WithExplorer(async window =>
        {
            window.Width = 2300;
            window.Height = 1150;
            await SelectFixtureFragment(window);
            await WaitFor(() => window.ClientSize.Width == 2300 && FindRecordBytes(window, 5) is not null);

            var navigation = GetById<Control>(window, "ToolNavigation");
            var workbench = GetById<Control>(window, "CaptureWorkbench");
            var navigationRight = navigation.TranslatePoint(new Point(navigation.Bounds.Width, 0), window)!.Value.X;
            var workbenchLeft = workbench.TranslatePoint(default, window)!.Value.X;
            var workbenchRight = workbench.TranslatePoint(new Point(workbench.Bounds.Width, 0), window)!.Value.X;
            var remaining = window.ClientSize.Width - workbenchRight;
            var width = workbench.Bounds.Width;
            SaveFrame(window, "app-wide-workbench");

            window.Width = 2400;
            await WaitFor(() => window.ClientSize.Width == 2400 && workbench.Bounds.Width > width);
            return (Left: workbenchLeft - navigationRight, Right: remaining, Growth: workbench.Bounds.Width - width);
        });

        await Assert.That(result.Left).IsGreaterThan(0);
        await Assert.That(result.Left == result.Right).IsTrue();
        await Assert.That(result.Growth).IsEqualTo(100d);
    }

    [Test]
    public async Task Search_and_fragment_filter_keep_only_matching_capture_records()
    {
        var result = await WithExplorer(async window =>
        {
            await WaitFor(() => IsRecordSelected(window, 1));
            var search = GetById<TextBox>(window, "CaptureRecordSearch");
            var records = GetById<ListBox>(window, "CaptureRecordList");
            Click(window, search);
            window.KeyTextInput("#001");
            await WaitFor(() => records.ItemCount == 1 && IsRecordSelected(window, 1));
            Click(window, GetById<Button>(window, "FilterFragments"));
            await WaitFor(() => records.ItemCount == 0 && FindById<Button>(window, "ClearCaptureFilters") is not null);
            Click(window, GetById<Button>(window, "ClearCaptureFilters"));
            await WaitFor(() => records.ItemCount == 16);
            var restored = records.ItemCount;

            Click(window, GetById<Button>(window, "FilterFragments"));
            await WaitFor(() => records.ItemCount is > 0 and < 16);
            Click(window, search);
            window.KeyTextInput("#012");
            await WaitFor(() => records.ItemCount == 1 && IsRecordSelected(window, 12));
            return (Count: records.ItemCount, Restored: restored, Matched: FindRow(window, 12) is not null);
        });

        await Assert.That(result.Matched).IsTrue();
        await Assert.That(result.Count).IsEqualTo(1);
        await Assert.That(result.Restored).IsEqualTo(16);
    }

    [Test]
    public async Task Splitter_drag_resizes_the_record_list_and_enter_restores_its_width()
    {
        var result = await WithExplorer(async window =>
        {
            await WaitFor(() => IsRecordSelected(window, 1));
            var list = GetById<ListBox>(window, "CaptureRecordList");
            var grip = GetById<Control>(window, "ResizeCaptureRecordList");
            var startWidth = list.Bounds.Width;
            var point = Center(grip, window);
            var target = point + new Vector(72, 0);
            window.MouseDown(point, MouseButton.Left);
            window.MouseMove(target, RawInputModifiers.LeftMouseButton);
            window.MouseUp(target, MouseButton.Left);
            await WaitFor(() => list.Bounds.Width > startWidth);
            var resizedWidth = list.Bounds.Width;

            window.KeyPress(Key.Enter, RawInputModifiers.None, PhysicalKey.Enter, null);
            await WaitFor(() => list.Bounds.Width == startWidth);
            return (Delta: resizedWidth - startWidth, Restored: list.Bounds.Width == startWidth);
        });

        await Assert.That(result.Delta).IsEqualTo(72d);
        await Assert.That(result.Restored).IsTrue();
    }

    [Test]
    public async Task Searching_a_large_capture_selects_the_final_record_and_shows_its_bytes()
    {
        var count = StressRecordCount();
        var file = Path.Combine(Path.GetTempPath(), $"packetlab-headless-{Guid.NewGuid():N}.pcap");
        try
        {
            WriteRepeatedCapture(file, count);
            var result = await WithExplorer(async window =>
            {
                var clock = Stopwatch.StartNew();
                await WaitFor(() => FindById<ListBox>(window, "CaptureRecordList") is { ItemCount: > 0 }, seconds: 45);
                var first = clock.ElapsedMilliseconds;
                var records = GetById<ListBox>(window, "CaptureRecordList");
                var status = GetById<TextBlock>(window, "CaptureStatus");
                await WaitFor(() => records.ItemCount == count && status.Text == file, seconds: 45);
                var indexed = clock.ElapsedMilliseconds;
                Click(window, GetById<TextBox>(window, "CaptureRecordSearch"));
                window.KeyTextInput($"#{count}");
                await WaitFor(() => IsRecordSelected(window, count) && FindRecordBytes(window, count) is not null, seconds: 45);
                Console.WriteLine($"Capture {count:N0} records · first displayed {first:N0} ms · indexed {indexed:N0} ms · final lookup {clock.ElapsedMilliseconds - indexed:N0} ms");

                return (Selected: IsRecordSelected(window, count), Filtered: records.ItemCount,
                    ByteCount: FindRecordBytes(window, count)!.ByteCount);
            }, file);

            await Assert.That(result.Selected).IsTrue();
            await Assert.That(result.Filtered).IsEqualTo(1);
            await Assert.That(result.ByteCount).IsEqualTo(1024);
        }
        finally
        {
            File.Delete(file);
        }
    }

    private static int StressRecordCount()
    {
        var supplied = Environment.GetEnvironmentVariable("PACKETLAB_STRESS_RECORDS");
        return int.TryParse(supplied, out var count) && count >= 12_000 ? count : 12_000;
    }
}
