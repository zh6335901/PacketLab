using Avalonia.Media;

namespace PacketLab.Desktop;

internal static class LinuxFonts
{
    private const string Assets = "avares://PacketLab.Desktop/Assets/Fonts";
    internal const string Body = Assets + "#Noto Sans SC";
    internal const string Mono = Assets + "#DejaVu Sans Mono";

    internal static FontManagerOptions Options => new()
    {
        DefaultFamilyName = Body,
        FontFallbacks = [new FontFallback { FontFamily = new(Body) }, new FontFallback { FontFamily = new(Mono) }]
    };
}
