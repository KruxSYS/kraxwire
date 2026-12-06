# Bundled fonts

These fonts are embedded into `kraxwire.exe` (`include_bytes!` in `src/theme.rs`). The files are unmodified upstream releases.

| File | Font | Licence | Source |
|---|---|---|---|
| `Inter-Regular.ttf`, `Inter-SemiBold.ttf` | Inter 4.1 (static) | SIL OFL 1.1 (`OFL-Inter.txt`) | github.com/rsms/inter release v4.1, `Inter-4.1.zip` → `extras/ttf/` |
| `CascadiaMono-Regular.ttf`, `CascadiaMono-SemiBold.ttf` | Cascadia Mono 2407.24 (static) | SIL OFL 1.1, Reserved Font Name "Cascadia Code" (`OFL-CascadiaMono.txt`) | github.com/microsoft/cascadia-code release v2407.24, `CascadiaCode-2407.24.zip` → `ttf/static/` |
| `DejaVuSans-Symbols.ttf` | DejaVu Sans, subset to arrows/shapes/symbols | Bitstream Vera / DejaVu licence (`LICENSE-DejaVu.txt`) | `/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf`, `scripts/fonts/subset-dejavu.sh` |

## Why these fonts (KruxSYS brand substitution)

kruxsys.com loads no web fonts. It uses the system stacks
`system-ui, -apple-system, "Segoe UI", Roboto, …` and `ui-monospace, "SFMono-Regular", "Cascadia Mono", "Segoe UI Mono", …`
(site.css l. 18–19). On Windows that means Segoe UI and Cascadia Mono. Segoe UI cannot be redistributed, so:

- **Inter** stands in for system-ui/Segoe UI. It is the closest open humanist sans, with the same proportions and an open aperture.
- **Cascadia Mono** is the face the site's own mono stack names, and Windows 11 visitors already see it there. Kraxwire uses it for numbers, axes, labels, badges and status lines.

The fonts are shipped unmodified. Cascadia's OFL has a Reserved Font Name, so the font may not be subset or renamed.
DejaVu Sans Symbols is the fallback for ↑ ↓ ● ⚠ ✕ ▾ and the other symbols that Inter and Cascadia lack.

The GlassWire-era fonts (Roboto, Roboto Condensed and Oswald) were removed in the KruxSYS restyle (2026-12-06).
