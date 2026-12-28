using Avalonia.Media;
using PacketLab.Desktop.Controls.PacketExplorer;
using TUnit.Core.Enums;
using static PacketLab.Desktop.E2ETests.ExplorerTestHost;

namespace PacketLab.Desktop.E2ETests.PacketExplorer;

public sealed class LinuxFontTests
{
    [Test]
    [RunOn(OS.Linux)]
    public async Task Explorer_resolves_its_bundled_fonts_for_labels_and_hex_bytes()
    {
        var result = await WithExplorer(async window =>
        {
            await WaitFor(() => FindRecordBytes(window, 1) is not null);
            var defaultFace = new Typeface(FontFamily.Default).GlyphTypeface;
            var body = new Typeface(ViewStyle.Body).GlyphTypeface;
            var mono = new Typeface(ViewStyle.Mono).GlyphTypeface;
            var textCovered = "Packet Explorer 捕获记录".All(c => body.CharacterToGlyphMap.TryGetGlyph(c, out _));
            var hexAdvances = "0123456789ABCDEF".Select(c => Advance(mono, c)).Distinct().ToArray();

            return (DefaultFamily: defaultFace.FamilyName, Body: body.FamilyName, Mono: mono.FamilyName,
                TextCovered: textCovered, FragmentArrow: mono.CharacterToGlyphMap.TryGetGlyph('↳', out _), HexAdvances: hexAdvances);
        });

        await Assert.That(result.DefaultFamily).IsEqualTo("Noto Sans SC");
        await Assert.That(result.Body).IsEqualTo("Noto Sans SC");
        await Assert.That(result.Mono).IsEqualTo("DejaVu Sans Mono");
        await Assert.That(result.TextCovered).IsTrue();
        await Assert.That(result.FragmentArrow).IsTrue();
        await Assert.That(result.HexAdvances.Length).IsEqualTo(1);
        await Assert.That(result.HexAdvances[0]).IsGreaterThan(0d);
    }

    private static double Advance(GlyphTypeface face, char c) =>
        face.CharacterToGlyphMap.TryGetGlyph(c, out var glyph) && face.TryGetGlyphMetrics(glyph, out var metrics)
            ? metrics.AdvanceWidth : throw new InvalidOperationException($"Missing hex glyph {c}.");
}
