# Bundled fonts

Embedded into `kraxwire.exe` (`include_bytes!` in `src/theme.rs`). No GlassWire assets.

| File | Font | Licence | Source |
|---|---|---|---|
| `Roboto-Regular.ttf`, `Roboto-Medium.ttf`, `RobotoCondensed-Bold.ttf` | Roboto 3.011 (static) | SIL OFL 1.1 (`OFL-Roboto.txt`) | github.com/googlefonts/roboto-3-classic release v3.011, `android/static/` |
| `Oswald-Variable.ttf` | Oswald (variable, default instance) | SIL OFL 1.1 (`OFL-Oswald.txt`) | github.com/google/fonts `ofl/oswald/Oswald[wght].ttf` |
| `DejaVuSans-Symbols.ttf` | DejaVu Sans, subset to arrows/shapes/symbols | Bitstream Vera / DejaVu licence (`LICENSE-DejaVu.txt`) | `/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf`, `scripts/fonts/subset-dejavu.sh` |

GlassWire uses Oswald, Roboto and Roboto Condensed as well (analysis.md §11); Flexo is commercial and not used.
