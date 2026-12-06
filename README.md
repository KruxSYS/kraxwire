# Kraxwire

*Kraxwire by KruxSYS.* A network monitor and firewall for Windows 10/11 (x64), modelled on GlassWire's behaviour and layout:
real-time traffic graph, usage history, alerts and a per-app firewall with Click to block,
Ask to connect and Block all modes. Driverless: it uses ETW, IP Helper and the WFP user-mode API only.

**Status:** 1.0.1 (stable). The product (service, GUI, kraxctl, installer) is verified end-to-end on a real
Windows VM; the website, release server, installer and updaters are the 1.0.0/1.0.1 deliverable.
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

## Website and release server
The repo carries the product site and the release server: one `web` service (compose.yaml,
`service.json`) serves the KruxSYS-styled pages from `site/` (nginx-unprivileged, two-stage build:
python renders the pages and gzips, nginx serves), plus the release endpoints from the
`kraxwire-releases` named volume:

| Endpoint | Answers |
|---|---|
| `/healthz` | `ok`, from the image alone |
| `GET /api/v1/version?channel=stable\|beta&arch=x64\|x64-setup` | the newest published manifest (version, sha256, size, download_url, notes) or 404 |
| `GET /api/v1/releases` | every published package |
| `/downloads/<ver>/<file>` | the published files (attachment), immutable cache |

Version numbers are one: `VERSION` (repo root) feeds the footer, `version.json` and the image
label; `scripts/release.sh` gates on it matching the Cargo workspace version and the CHANGELOG
section. Build the stack on a host with:

```sh
./install.sh                     # seeds .env, builds the image, up -d, waits healthy, prints the URL
scripts/auto-update.sh           # the stack updater (ai-pipe-invoked): newest tag > applied tag → redeploy
```

`compose.yaml` and `service.json` list the volume in `persist`, so published releases and the
updater's state (`state/last-applied` inside the volume) survive redeploys.

## Releases
`scripts/release.sh` builds the two deterministic packages (setup.zip = the whole dist folder,
portable.zip = the three exes + README); `scripts/publish-release.sh <ver>` stages them into the
releases volume from `dist/` (releases.json, updates manifests, downloads/<ver>/ with SHA256SUMS
and the CHANGELOG section as notes). The CHANGELOG section is the gate: a version without one is
refused. Tags: `v<version>` on the release commit.

## Installing and updating Windows
- **Installer** (`dist/install.ps1`, the setup package's `install.cmd`): idempotent — first
  install or upgrade in place (stops the service, copies the new files, re-points the service at
  the new folder, keeps `%ProgramData%\Kraxwire` data, rules and the logon task); verifies every
  copied file against the package's SHA256SUMS; prints the installed version and the site URL.
  Uninstall (`uninstall.ps1`) removes the service, tasks and files; `-Purge` also deletes the data.
- **Windows updater** (`scripts/win/kraxwire-update.ps1`, the O10 script client): checks
  `/api/v1/version?channel=stable&arch=x64-setup`, downloads the setup package, verifies its
  SHA-256 and every file inside it, re-runs the installer and verifies the service is back;
  `-Schedule` registers a daily scheduled task. The in-app self-updater
  (`kraxwire-service update`) is the declared follow-up.

The updater scripts and the stack updater are the two mechanisms; both read the same manifest.

## Service (elevated prompt)
```
kraxwire-service.exe install | start | status | stop | uninstall
kraxctl.exe status
```

## IPC
- `\\.\pipe\Kraxwire.Ctl.v1`: SYSTEM + elevated Administrators. Every state-changing request goes here.
- `\\.\pipe\Kraxwire.View.v1`: adds Authenticated Users (read + write-data only). Read-only queries; mutating requests get `Forbidden`.

Frames are a little-endian `u32` length followed by JSON. `Hello{proto:1}` → `Welcome`.

## Configuration, data and rollback
- **Stack config**: `.env` (seeded from `.env.example` by `install.sh`) — `MANIFEST_CACHE_CONTROL`
  and `DOWNLOAD_MAX_AGE` for the release endpoints. `KRAXWIRE_SITE_URL` is the printed address.
- **Product data**: `%ProgramData%\Kraxwire` on the Windows host (rules, history, the SQLite db) —
  keep the folder when backing up; `uninstall.ps1 -Purge` deletes it.
- **Manual rollback**: `git checkout v<previous>` then `./install.sh` (or let `scripts/auto-update.sh`
  do it — the previous healthy tag is in `state/last-applied` inside the releases volume).
