using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Input;
using Avalonia.Threading;
using Avalonia.VisualTree;
using static PacketLab.Desktop.E2ETests.ExplorerTestHost;

namespace PacketLab.Desktop.E2ETests.Shell;

public sealed class UseShellTests
{
    [Test]
    public async Task Compact_navigation_keeps_all_tool_icons_and_restores_folded_groups()
    {
        var result = await WithExplorer(async window =>
        {
            await SelectFixtureFragment(window);
            var rail = GetById<Control>(window, "ToolNavigation");
            var simulator = GetById<Button>(window, "NetworkSimulatorTool");
            var expandedWidth = rail.Bounds.Width;
            bool Shown(Button tool) => window.GetVisualAt(Center(tool, window)) is { } hit &&
                (hit == tool || tool.IsVisualAncestorOf(hit));

            await WaitFor(() => Shown(simulator));
            Click(window, GetById<Button>(window, "NetworkExperimentsGroup"));
            await WaitFor(() => !Shown(simulator));
            SaveFrame(window, "app-folded");

            Click(window, GetById<Button>(window, "ToggleNavigationRail"));
            await WaitFor(() => rail.Bounds.Width < expandedWidth && Shown(simulator));
            var unavailable = new[] { "LiveCaptureTool", "NetworkSimulatorTool", "NetworkBenchmarkTool" }
                .Select(id => GetById<Button>(window, id)).ToArray();
            var disabled = unavailable.All(tool => Shown(tool) && !tool.IsEffectivelyEnabled);
            SaveFrame(window, "app-compact");

            Click(window, GetById<Button>(window, "ToggleNavigationRail"));
            await WaitFor(() => rail.Bounds.Width == expandedWidth && !Shown(simulator));
            Click(window, GetById<Button>(window, "NetworkExperimentsGroup"));
            await WaitFor(() => Shown(simulator));

            return (Disabled: disabled, Selection: IsRecordSelected(window, 5));
        });

        await Assert.That(result.Disabled).IsTrue();
        await Assert.That(result.Selection).IsTrue();
    }

    [Test]
    public async Task Narrow_navigation_drawer_dismisses_on_escape_backdrop_and_tool_selection()
    {
        var result = await WithExplorer(async window =>
        {
            window.Width = 620;
            await SelectFixtureFragment(window);
            var rail = GetById<Control>(window, "ToolNavigation");
            await WaitFor(() => !rail.IsHitTestVisible);
            var toggle = GetById<Button>(window, "NavigationDrawerToggle");

            async Task OpenDrawer()
            {
                Click(window, toggle);
                await WaitFor(() => rail.IsHitTestVisible && rail.TranslatePoint(default, window) is { X: >= 0 });
            }

            await OpenDrawer();
            var backdrop = new Point((rail.Bounds.Width + window.ClientSize.Width) / 2, window.ClientSize.Height / 2);
            window.MouseMove(backdrop);
            SaveFrame(window, "app-drawer");
            window.KeyPress(Key.Escape, RawInputModifiers.None, PhysicalKey.Escape, null);
            await WaitFor(() => !rail.IsHitTestVisible && toggle.IsFocused);
            await OpenDrawer();

            Click(window, window, backdrop);
            await WaitFor(() => !rail.IsHitTestVisible);
            await OpenDrawer();

            Click(window, GetById<Button>(window, "PacketExplorerTool"));
            await WaitFor(() => !rail.IsHitTestVisible && toggle.IsFocused);
            return IsRecordSelected(window, 5);
        });

        await Assert.That(result).IsTrue();
    }

    [Test]
    public async Task Caption_buttons_maximize_restore_minimize_and_close_the_window()
    {
        var result = await WithExplorer(window =>
        {
            Click(window, GetById<Button>(window, "WindowToggleSize"));
            var maximized = window.WindowState;
            Click(window, GetById<Button>(window, "WindowToggleSize"));
            var restored = window.WindowState;
            Click(window, GetById<Button>(window, "WindowMinimize"));
            var minimized = window.WindowState;
            window.WindowState = WindowState.Normal;
            Dispatcher.UIThread.RunJobs();
            Click(window, GetById<Button>(window, "WindowClose"));

            return Task.FromResult((Maximized: maximized, Restored: restored, Minimized: minimized, Visible: window.IsVisible));
        }, file: null);

        await Assert.That(result.Maximized).IsEqualTo(WindowState.Maximized);
        await Assert.That(result.Restored).IsEqualTo(WindowState.Normal);
        await Assert.That(result.Minimized).IsEqualTo(WindowState.Minimized);
        await Assert.That(result.Visible).IsFalse();
    }
}
