# Kraxwire

*Kraxwire by KruxSYS.* A network monitor and firewall for Windows 10/11 (x64), modelled on GlassWire's behaviour and layout:
real-time traffic graph, usage history, alerts and a per-app firewall with Click to block,
Ask to connect and Block all modes. Driverless: it uses ETW, IP Helper and the WFP user-mode API only.

**Status:** M4 (workspace skeleton). The service, IPC and GUI shell work; capture, firewall and alerts come in M6–M8.
Plans and progress live outside the repo, in the pipeline notes (`.pipeline/plan.md`, `progress.md`).

## Layout
| Crate | Purpose |
|---|---|
| `crates/kraxwire-core` | platform-independent logic: IPC protocol v1, (later) aggregation, rules, alerts, DB. Unit-tested on Linux |
| `crates/kraxwire-win` | Windows glue: named pipes with SDDL, elevation, (later) ETW/WFP/IP Helper |
| `crates/kraxwire-service` | `kraxwire-service.exe`, the Windows service `KraxwireSvc` (LocalSystem) + management CLI |
| `crates/kraxctl` | `kraxctl.exe`, a CLI client for diagnostics and scripted tests |
| `crates/kraxwire` | `kraxwire.exe`, the egui/eframe GUI (`--demo` runs without a service; `--renderer glow\|wgpu`) |

## Look (KruxSYS brand)
The GUI follows the KruxSYS design language (kruxsys.com):
- dark navy surfaces (`#0c1016`) with thin square borders
- one cyan accent (`#22d3ee`) and corner-bracket panels
- Inter for text and Cascadia Mono for numbers, labels and status lines
- amber incoming and violet outgoing traffic

The theme lives in `crates/kraxwire/src/theme.rs` (tokens only; views use no literal colours, a unit test checks this). The mark, tray states and exe icon are SVG masters in `crates/kraxwire/assets/brand/` (`scripts/brand/make-icons.sh` regenerates the exports). Fonts and their licences are in `crates/kraxwire/assets/fonts/`, and `scripts/brand/contrast.py` prints the WCAG contrast table. Keyboard: Ctrl+1..4 tabs, Ctrl+, Settings, Esc closes dialogs and panes.

## Build
```sh
cargo test                       # Linux: core tests
./scripts/build-dist.sh          # Windows release binaries → dist/ (x86_64-pc-windows-gnu, static CRT)
```

## Service (elevated prompt)
```
kraxwire-service.exe install | start | status | stop | uninstall
kraxctl.exe status
```

## IPC
- `\\.\pipe\Kraxwire.Ctl.v1`: SYSTEM + elevated Administrators. Every state-changing request goes here.
- `\\.\pipe\Kraxwire.View.v1`: adds Authenticated Users (read + write-data only). Read-only queries; mutating requests get `Forbidden`.

Frames are a little-endian `u32` length followed by JSON. `Hello{proto:1}` → `Welcome`.
