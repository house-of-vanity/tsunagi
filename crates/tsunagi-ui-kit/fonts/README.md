# Shared fonts

`app_fonts()` embeds these assets for desktop and Android. The existing Latin
and monospace faces keep their priority. Noto fills missing characters in all
families, including code and bold titles; fallback glyphs use regular weight.

The following unmodified fonts are distributed under SIL OFL 1.1:

| File | Upstream source | License |
| --- | --- | --- |
| `NotoSans-Regular.ttf` | [Noto Sans](https://github.com/notofonts/noto-fonts/blob/ffebf8c1ee449e544955a7e813c54f9b73848eac/hinted/ttf/NotoSans/NotoSans-Regular.ttf) | `NotoSans-OFL.txt` |
| `NotoSansArmenian-Regular.ttf` | [Noto Sans Armenian](https://github.com/notofonts/noto-fonts/blob/ffebf8c1ee449e544955a7e813c54f9b73848eac/hinted/ttf/NotoSansArmenian/NotoSansArmenian-Regular.ttf) | `NotoSans-OFL.txt` |
| `NotoSansGeorgian-Regular.ttf` | [Noto Sans Georgian](https://github.com/notofonts/noto-fonts/blob/ffebf8c1ee449e544955a7e813c54f9b73848eac/hinted/ttf/NotoSansGeorgian/NotoSansGeorgian-Regular.ttf) | `NotoSans-OFL.txt` |
| `NotoSansCJKjp-Regular.otf` | [Noto Sans CJK JP](https://github.com/notofonts/noto-cjk/blob/f8d157532fbfaeda587e826d4cd5b21a49186f7c/Sans/OTF/Japanese/NotoSansCJKjp-Regular.otf) | `NotoSansCJK-OFL.txt` |

SHA-256 of these font files, in table order:

```text
b85c38ecea8a7cfb39c24e395a4007474fa5a4fc864f6ee33309eb4948d232d5
c3332abfe298018517d7f5b687a9c0f5c92f163ea9258f23934eaa7a9378f40e
b36ab61cbdd820ffd32f957f704f5bf0c53655e820b7a64001091058919a11a6
68a3fc98800b2a27b371f2fb79991daf3633bd89309d4ffaa6946fd587f375b5
```

Noto Sans extends Latin, Greek and Cyrillic coverage. The complete CJK face
covers Japanese kana and kanji, simplified/traditional Chinese and Korean
Hangul without a text-specific subset. It uses Japanese regional Han forms;
there is no per-language OpenType `locl` selection in this renderer.

The additional embedded data is about 16.3 MiB. It stays in the executable;
glyphs are rasterized on demand rather than loading every glyph into the atlas.
The existing Source Sans Pro Bold, Noto Symbols 2 and Noto Emoji retain their
adjacent license files.

egui 0.31 lays out individual characters and pair kerning. Adding fonts does
not implement bidirectional text or complex-script shaping. Arabic, Indic
scripts, combining sequences and regional typography need further renderer
work; these assets do not imply universal language support.

The headless glyph test uses only these bundled definitions and checks all
three font families. Chat tests also preserve and copy mixed-language content.
