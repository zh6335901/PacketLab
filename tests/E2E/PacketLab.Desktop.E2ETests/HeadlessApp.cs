using Avalonia;
using Avalonia.Headless;

[assembly: NotInParallel]

namespace PacketLab.Desktop.E2ETests;

public sealed class HeadlessApp
{
    public static AppBuilder BuildAvaloniaApp() => PacketLab.Desktop.Program.CreateAppBuilder().UseSkia()
        .UseHeadless(new AvaloniaHeadlessPlatformOptions { UseHeadlessDrawing = false });
}
