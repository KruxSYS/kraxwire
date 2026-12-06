# Kraxwire brand assets (KruxSYS)

Kraxwire is a KruxSYS product. Its marks follow the KruxSYS logo grammar (kruxsys.com `assets/brand/logo.ce36e02f37.svg`):
- a square `#0c1016` tile with a `#2a3442` border
- cyan `#22d3ee` corner brackets at the top left and bottom right
- a light `#e8ecf2` and cyan glyph with square, mitred shapes

The glyph is Kraxwire's own and **not a copy of the KruxSYS mark**. KruxSYS has a cyan stem, a light chevron and a cyan joint square. Kraxwire has a **light K stem** and the K's arms drawn as a **cyan signal trace** with 45° bends, like a circuit-board trace. The lower leg branches off the upper arm, and both ends finish in **square pins**, as on the kruxsys.com system map. It reads as "K", as "wire" and as a network trace.

| File | What |
|---|---|
| `kraxwire.svg` | The mark, 64-unit master for 32 px and up. `theme::logo_mark` draws the same geometry in the app (top bar, About, toasts). |
| `kraxwire-small.svg` | Pixel-aligned variant for 16–24 px and the tray (a 16-unit grid; the edge is one step lighter, `#3a4658`, so the tile shows on a dark taskbar). |
| `kraxwire-wordmark.svg` | The mark, `KRAXWIRE` in Inter SemiBold and `by KruxSYS` in Cascadia Mono, with **SYS** in cyan as in the KruxSYS wordmark. |
| `tray-<state>.svg` | Tray states, **generated** from `kraxwire-small.svg` (do not edit). Normal, unread (red LED), off (grey trace), blockall (red trace on a red-tinted tile) and paused (orange pause bars). |
| `png/` | PNG exports: the mark at 16–256 px, tray states at 16 and 32, the wordmark at 720 px. |
| `rgba/` | Raw RGBA embedded by `src/icons.rs`: `window-64` and `tray-<state>-32`. |
| `../kraxwire.ico` | The exe icon resource (`kraxwire.rc`): the small mark at 16/20/24 and the master at 32/40/48/64/256, as 32-bit BMP frames. |

Regenerate everything with `scripts/brand/make-icons.sh` (inkscape and Pillow). `cargo test -p kraxwire` then checks that the `.ico`'s 64 px frame equals the embedded window icon, and that the tray states differ.

Colours: `.pipeline/restyle-plan.md` §1 and `src/theme.rs`. The tray states use the theme's status tones:
- danger `#ff8a80` for unread and Block All
- warning `#ff9a52` for paused
- muted `#8e9bb0` for off

Incoming amber is never used here; it means incoming traffic only.
