# Kraxwire

*Kraxwire by KruxSYS.* A network monitor and firewall for Windows 10/11 (x64), modelled on GlassWire's behaviour and layout:
real-time traffic graph, usage history, alerts and a per-app firewall with Ask to connect,
Click to block and Block all modes. Driverless: it uses ETW, IP Helper and the WFP user-mode API only.

![Kraxwire 1.2.0: live traffic graph with the Ask to Connect prompt](docs/screenshots/ask.png)

| Firewall | Alerts |
|---|---|
| ![Firewall page](docs/screenshots/firewall.png) | ![Alerts page](docs/screenshots/alerts.png) |
| **Usage** | **Settings** |
| ![Usage page](docs/screenshots/usage.png) | ![Settings page](docs/screenshots/settings.png) |

*Screenshots: Kraxwire 1.2.0 `--demo` (synthetic traffic) on the Windows 11 VM.*

**Status:** 1.4.7 (stable). 1.4.7: selecting an app or traffic type on the Graph tab lists its
connections in FIG.02 (host, port, first/last seen, live, bytes). 1.4.6: selecting an entry on the Graph tab no longer flashes the list
or scrolls it back to the top. 1.4.5: the window can be dragged by the top bar straight away, and
the status bar is evenly spaced. 1.4.4: a smooth Inspector with many entries, a top bar that adapts
to narrow windows, a two-line status bar and lists that only draw their visible rows. 1.4.3: the Graph → Hosts app list is sortable by any column and stays
smooth with thousands of rows. 1.4.2: on Graph → Hosts, selecting a host turns FIG.02 into a list
of the apps that connected to it (port, type, first/last seen, live connections, bytes).
1.4.1: the Inspector's connection history sorts by any column
header, and its tables scroll sideways instead of being cut off in a small window.

New in 1.4.0:

- **Inspector tab**: double-click an app (or right-click → Inspect connections) to see its open
  ports, live connections and per-host connection history (first/last seen, time with traffic,
  bytes).
- **Graph FIG.02** lists every app's traffic over the selected span; the **footer** shows the
  current total download/upload rate.

1.3.2 fixes paste/copy in the GUI (Ctrl+V did nothing, e.g. in the
VirusTotal key box: the build lacked eframe's `clipboard` feature).

New in 1.3.1:

- **Fixed traffic types** (everything showed as "Other": ETW ports were read byte-swapped; stored
  history is corrected on upgrade).
- **Internet / Local network** rows in the graph's Traffic list; drag the window from the empty
  top bar.

New in 1.3.0:

- **Kill switch:** optionally block every connection except loopback while the Kraxwire service is
  stopped (persistent WFP filters added on stop, lifted when the service has re-applied the rules).
- **Settings** columns are balanced by height (the right side was much longer).

New in 1.2.0:

- **Ask to connect by default** for new installs (listed first everywhere; upgrades keep their mode).
- **No title bar:** Kraxwire draws its own (drag the logo, double-click to maximise, window buttons,
  resizable edges). The app starts **as administrator** (manifest); the logon task starts it without a prompt.
- **Delete an app from the firewall** (rules and filters go, usage stays; it returns as a new app).
- **Allow all local connections** (LAN, link-local, multicast, broadcast) in every mode.
- **Startup gate:** optionally block connections at startup until the service has applied the rules
  (boot-time + persistent WFP filters; only loopback, DNS, DHCP, essentials and Kraxwire get through).
- **Internet lost / restored** toasts with the outage length.
- **VirusTotal**: analyse an app by its SHA-256 with your own key (DPAPI-encrypted), upload unknown files.
- **Check for updates** in Settings, with Install; essentials **Browse…** with the native file dialog.
- Fixed: tab and filter switches render at once (they lagged up to ~1 s); the firewall search keeps
  focus while typing; closing a toast marks its alert read; Settings → Revert works.

1.2.0 on the Windows 11 VM: silent upgrade 1.0.1 → 1.1.1 → 1.2.0 keeping the stored mode, the
new window, update check against the staging stack, delete app, and the startup gate's
stop/start lifecycle (`scripts/vm/v120/`). That run also found and fixed a crash at every service
stop (present since 1.0). **1.2.0 is published on the live site** (stack 0692923 auto-applied,
`publish-release.sh 1.2.0 --live`, live battery 36 PASS, layout check passed). The product (service, GUI, kraxctl) is verified
end-to-end on a real Windows VM. It ships as one
installer exe (`Kraxwire-<ver>-setup.exe`) with a single-exe updater (`kraxwire-update.exe`), next to
the website and release server (https://kraxwire.kruxsys.com). How the firewall works (WFP layers,
weights, Ask to connect, limitations): `site/pages/docs.html#how-it-works`.
Plans and progress live outside the repo, in the pipeline notes (`.pipeline/plan.md`, `progress.md`).

## Layout
| Crate | Purpose |
|---|---|
| `crates/kraxwire-core` | platform-independent logic: IPC protocol v1, (later) aggregation, rules, alerts, DB. Unit-tested on Linux |
| `crates/kraxwire-win` | Windows glue: named pipes with SDDL, elevation, (later) ETW/WFP/IP Helper |
| `crates/kraxwire-service` | `kraxwire-service.exe`, the Windows service `KraxwireSvc` (LocalSystem) + management CLI |
| `crates/kraxctl` | `kraxctl.exe`, a CLI client for diagnostics and scripted tests |
| `crates/kraxwire` | `kraxwire.exe`, the egui/eframe GUI (`--demo` runs without a service; `--renderer glow\|wgpu`) |
| `crates/kraxwire-update` | `kraxwire-update.exe`, the updater: manifest → setup.exe → SHA-256 → silent install → version check |
| `scripts/installer` | `kraxwire.nsi`, the NSIS installer/uninstaller, and its wizard art |
| `site/` | the website and release server (see below) |

## Look (KruxSYS brand)
The GUI follows the KruxSYS design language (kruxsys.com):
- dark navy surfaces (`#0c1016`) with thin square borders
- one cyan accent (`#22d3ee`) and corner-bracket panels
- Inter for text and Cascadia Mono for numbers, labels and status lines
- amber incoming and violet outgoing traffic

The theme lives in `crates/kraxwire/src/theme.rs` (tokens only; views use no literal colours, a unit test checks this). The mark, tray states and exe icon are SVG masters in `crates/kraxwire/assets/brand/` (`scripts/brand/make-icons.sh` regenerates the exports). Fonts and their licences are in `crates/kraxwire/assets/fonts/`, and `scripts/brand/contrast.py` prints the WCAG contrast table. Keyboard: Ctrl+1..4 tabs, Ctrl+, Settings, Esc closes dialogs and panes.

## Build
```sh
cargo test --workspace --locked  # Linux: core, GUI, kraxctl and updater tests
./scripts/build-dist.sh          # Windows release binaries → dist/ (x86_64-pc-windows-gnu, static CRT,
                                 # import gate: system DLLs only)
./scripts/release.sh             # + dist/Kraxwire-<ver>-setup.exe, -portable.zip and SHA256SUMS
node scripts/site-layout-check.mjs http://<site>   # homepage/site layout check at 5 widths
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
`scripts/release.sh` builds the two packages from `dist/`:

- **`Kraxwire-<ver>-setup.exe`**, the installer: NSIS 3.09 (pinned in `nsis.lock`, fetched and
  SHA-256-checked by `scripts/fetch-nsis.sh`, run natively on Linux, as in Krunk), script
  `scripts/installer/kraxwire.nsi`. VERSIONINFO: Kraxwire / KruxSYS / `VERSION`; asks for admin.
- **`Kraxwire-<ver>-portable.zip`**, the three app exes + README, deterministic (sorted names,
  fixed timestamps).
- **`SHA256SUMS`** covering both packages and the loose exes.

**Reproducibility:** the setup's payload and wizard art are touched to `SOURCE_DATE_EPOCH` (default:
the last commit's time) before makensis runs, so rebuilding the same commit from the same exes
gives a byte-identical setup.exe (checked for 1.1.0: two builds, same SHA-256, also after touching
the sources). The exes themselves come from the pinned toolchain and `Cargo.lock`; a clean rebuild
on another machine is not guaranteed to be bit-identical (paths, toolchain patch level), so the
published `SHA256SUMS` are the reference.

`scripts/publish-release.sh <ver> [--live | --volume NAME]` stages a version into a releases
volume (releases.json, the `updates/<channel>/<arch>.json` manifests, `downloads/<ver>/` with
`SHA256SUMS` and the CHANGELOG section as notes). The CHANGELOG section is the gate: a version
without one is refused, and since 1.1.0 the `x64-setup` package must be the setup.exe. Tags:
`v<version>` on the release commit.

**Publishing 1.2.0 to the live site (done 2026-12-06, after the 1.2.0 stack was applied):**

```sh
scripts/publish-release.sh 1.2.0 --live          # x64-setup → setup.exe, x64 → portable.zip
scripts/staging-battery.sh <live-url> 1.2.0 1.1.1 1.1.0 1.0.0
```

### 1.2.0 verification status

- **Not tested: a reboot with the startup gate on.** The boot-time (`FWPM_FILTER_FLAG_BOOTTIME`)
  filters were accepted under the Kraxwire provider and sublayer on the VM, but the pre-BFE window
  itself is unproven.
- **Not tested: a real internet outage.** The "Internet connection lost / restored" alerts are
  covered by unit tests only.
- **Not tested: the UAC consent prompt for `kraxwire.exe`.** UAC is off on the VM (EnableLUA=0).
- **Operator actions:** push `main` and the `v1.2.0` tag; decide whether the repository should be
  public (the README screenshots and the site's GitHub link need it); test "Analyse on VirusTotal"
  with a real API key.

Staging a release first: `service_stage`, then `docker volume ls` for the stage volume
(`stage-kraxwire_kraxwire-releases`), `scripts/publish-release.sh <ver> --volume <that volume>` and
`scripts/staging-battery.sh http://dind:<port> <ver> <older...>`.

**Backfilling 1.0.1** (only ever published to staging) from its tag, only if it rebuilds
byte-identically to the published hashes:

```sh
git worktree add /work/kraxwire-v101 v1.0.1 && (cd /work/kraxwire-v101 && CARGO_TARGET_DIR=/work/kraxwire-v101-target scripts/release.sh)
sha256sum /work/kraxwire-v101/dist/Kraxwire-1.0.1-*.zip   # must be d1e415f9… (setup.zip) and 7bb8b5e6… (portable.zip)
scripts/publish-release.sh 1.0.1 --live --dist-dir /work/kraxwire-v101/dist
git worktree remove --force /work/kraxwire-v101 && rm -rf /work/kraxwire-v101-target
```

Publishing 1.1.0 switched `arch=x64-setup` to the exe at once: from then on a 1.0.x
`kraxwire-update.ps1` stops with an error and changes nothing (it never completed against this
server anyway, see below); 1.0.x
machines upgrade by running the 1.1.0 setup once by hand.

## Installing and updating Windows
- **Install / upgrade:** run `Kraxwire-<ver>-setup.exe` (UAC). Interactive: welcome, two options
  ("Start Kraxwire at logon", "Check for updates daily"), folder (first install only), finish
  with "Start Kraxwire". The same exe upgrades in place: it closes the app, stops the service,
  checks every file can be replaced (an in-use file is moved aside to `*.old-kraxwire`; if one can
  be neither, nothing changes, exit 3), keeps a rollback copy, copies the files, re-points and
  starts the service and checks it reports the new version — or puts the previous version back
  (exit 4). `%ProgramData%\Kraxwire` (rules, history, settings) is never touched, and the existing
  tasks are kept. A 1.0.x installation made by `install.ps1` is found through the service's
  ImagePath and upgraded the same way (its scripts are deleted).
  - Switches: `/S` silent · `/D=<folder>` (first install; last on the line) · `/SITE=<url>` the
    updater's release server · `/NOAUTOSTART` · `/NOUPDATETASK`.
  - Exit codes: 0 ok · 1 cancelled · 2 precondition (not admin, not 64-bit, older than Windows 10,
    another setup running) · 3 a file is in use, nothing changed · 4 the service did not start,
    previous version restored (or, on a first install, nothing left installed).
  - It registers Apps & features (`Kraxwire`, KruxSYS, version, icon, uninstall strings), the
    Start-menu shortcut, the logon task **Kraxwire GUI** and the daily task **Kraxwire update**
    (SYSTEM, 10:00). Log: `%ProgramData%\Kraxwire\logs\setup.log`.
- **Uninstall:** Apps & features, or `uninstall.exe [/S] [/PURGE]` in the install folder. Removes
  the service, every Kraxwire WFP filter, the sublayer and the provider, both tasks, the shortcut
  and the files; data is kept unless "Also delete my Kraxwire data" is ticked or `/PURGE` is
  passed. Exit 1 if the service is still registered afterwards. Note for scripts: an NSIS
  uninstaller copies itself to `%TEMP%` and returns at once; wait for that copy (`Au_.exe`) or run
  `uninstall.exe /S _?=<install folder>` (then delete `uninstall.exe` and the folder yourself).
- **Updater** `kraxwire-update.exe` (in the install folder; the daily SYSTEM task runs it with
  `--scheduled`):
  1. `GET <site>/api/v1/version?channel=<stable|beta>&arch=x64-setup`; the manifest must name
     `/downloads/<ver>/Kraxwire-<ver>-setup.exe` on the same site, a 64-hex SHA-256 and a sane size;
  2. compare with the installed version (`kraxwire-service.exe --version`);
  3. download into `%ProgramData%\Kraxwire\updates\<ver>\` (SYSTEM/Administrators-only folder;
     links refused) and check size + SHA-256;
  4. re-hash it while holding it write-locked and run it with `/S /UPDATE`; wait up to 10 minutes
     (a setup still running then is left to finish, never killed: exit 7);
  5. check that the service runs and reports the new version over its pipe; 6. delete the download.

  `kraxwire-update.exe --check | --force | --site URL | --channel stable|beta | --configure`.
  Exit codes: 0 up to date or updated · 10 update available (`--check`) · 11 nothing published ·
  1 usage/config (not installed, not elevated) · 2 network or manifest · 3 size/SHA-256 mismatch ·
  4 setup failed, version unchanged · 5 service not at the new version · 6 another update or
  setup running · 7 setup still running after 10 minutes. Log:
  `%ProgramData%\Kraxwire\logs\update.log` (rotated at 1 MB).
  - **Site:** `--site`, else `%ProgramData%\Kraxwire\updates\updater.json` (written by the setup's
    `kraxwire-update --configure [--site <url>]`; trusted only while only SYSTEM/Administrators can
    change it), else the built-in `https://kraxwire.kruxsys.com`.
  - **The running updater is locked** while the setup replaces it: the setup renames the in-use
    `kraxwire-update.exe` to `kraxwire-update.exe.old-kraxwire` (allowed for a running image) and
    writes the new one; the next run deletes the old file.
- **Migration from 1.0.x:** run the 1.1.0 setup.exe once by hand (see above). The 1.0.x
  `kraxwire-update.ps1` cannot install it: it exits 1 at the download step, before it stops
  anything (verified on the VM, step a0). In fact it never could complete against this server:
  it builds its download path from a `file_name` field the update manifests do not carry, so no
  1.0.x machine has ever updated itself. The 1.0.x scripts live on in `scripts/legacy/` (not shipped).

Two update mechanisms, one manifest: `kraxwire-update.exe` for Windows machines, `scripts/auto-update.sh`
for the website stack.

## Service (elevated prompt)
```
kraxwire-service.exe install | start | status | stop | uninstall
kraxctl.exe status
```

## IPC
- `\\.\pipe\Kraxwire.Ctl.v1`: SYSTEM + elevated Administrators. Every state-changing request goes here.
- `\\.\pipe\Kraxwire.View.v1`: adds Authenticated Users (read + write-data only). Read-only queries; mutating requests get `Forbidden`.

Frames are a little-endian `u32` length followed by JSON. `Hello{proto:1}` → `Welcome`.

## Configuration, data, backup and rollback
- **Stack config**: `.env` (seeded from `.env.example` by `install.sh`; never committed) —
  `MANIFEST_CACHE_CONTROL` and `DOWNLOAD_MAX_AGE` for the release endpoints, and the optional
  `KRAXWIRE_REV` (the footer REV line; `install.sh` sets it from git, empty means `v<version>`).
  No secrets anywhere. The site's version and build date are **not** configurable: the build reads
  `VERSION` and the release date from `CHANGELOG.md` (compose `additional_contexts`, the root
  `.dockerignore` sends only those two files), so a kept `.env` can never stamp a stale version.
  (Until 1.1.0 they came from `KRAXWIRE_VERSION` / `BUILD_DATE` / `GIT_REV` in `.env`; ai-pipe keeps
  `.env` across deploys, and the first 1.1.0 deploy showed 1.0.1. Those keys are ignored now.)
- **Release data**: the named volume `kraxwire-releases` (`<project>_kraxwire-releases`, listed in
  `service.json` `persist`): `downloads/`, `api/releases.json`, `updates/` and `state/last-applied`.
  Back it up with
  `docker run --rm -v live-kraxwire_kraxwire-releases:/r:ro -v "$PWD":/b alpine:3.21 tar -C /r -czf /b/kraxwire-releases.tgz .`
  and restore by extracting into the (empty) volume the same way.
- **Product data**: `%ProgramData%\Kraxwire` on each Windows machine (the SQLite database with rules,
  history, alerts and settings; `logs\`; `updates\` for the updater). Back it up by copying the
  folder while the service is stopped (`kraxwire-service stop`). Upgrades and `uninstall.exe` keep
  it; `uninstall.exe /PURGE` deletes it.
- **Rollback, website**: `git checkout v<previous>` then `./install.sh` (or let
  `scripts/auto-update.sh` do it — the last healthy tag is in `state/last-applied` inside the
  releases volume). Published releases stay in the volume.
- **Rollback, Windows**: run the previous version's setup.exe (all versions stay on the download
  page); it installs over the newer one and keeps the data. Disable the daily task first
  (`schtasks /Change /TN "Kraxwire update" /DISABLE`) or it updates again the next day. A failed
  upgrade rolls itself back (setup exit 4).
