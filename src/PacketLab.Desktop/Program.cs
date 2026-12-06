using Avalonia;

namespace PacketLab.Desktop;

internal static class Program
{
    [STAThread]
    public static void Main(string[] args) => CreateAppBuilder()
        .UsePlatformDetect()
        .StartWithClassicDesktopLifetime(args);

    internal static AppBuilder CreateAppBuilder()
    {
        var builder = AppBuilder.Configure<App>();

        return OperatingSystem.IsLinux() ? builder.With(LinuxFonts.Options) : builder;
    }
}
