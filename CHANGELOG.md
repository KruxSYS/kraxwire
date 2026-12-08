# Changelog

All notable changes to Kraxwire. The format follows Keep a Changelog; versions are semantic.

## [1.4.7] - 2026-12-08

### Added

- **Graph → Apps and Graph → Traffic: FIG.02 shows the connections behind the selection**, like
  the Hosts tab. Select an app, a traffic type, Internet or Local network and FIG.02 becomes
  **CONNECTIONS**: one row per app, remote host (hostname and address) and port, with traffic
  type, first and last seen, time with traffic, live connections and bytes, sortable by any
  column. The column fixed by the selection is left out (no APP column for an app, no TYPE
  column for a traffic type). Backed by a new read-only service request (`GetConnHistory`,
  any graph filter); the Hosts tab uses it too, so its rows now also split by remote host.

## [1.4.6] - 2026-12-08

### Fixed

- **Graph tab: no flash and no jump to the top when selecting an entry.** Selecting an app,
  traffic type or host changed the graph filter, and the GUI then threw away the Apps /
  Traffic / Hosts lists as if the time span had changed. For a moment the list was empty (the
  flash) and its scroll position reset to the top. The lists do not depend on the filter, so
  they are now kept and refreshed in place; only a new scale or pause drops them.
- Graph → Hosts: while the apps of a newly selected host load, FIG.02 keeps the previous rows
  for up to half a second instead of flashing "Loading…".

## [1.4.5] - 2026-12-08

### Fixed

- **Moving the window:** the first drag of the top bar did nothing, e.g. right after the
  window opened or after it was moved once. Moving or resizing the window (and a click that
  opened it from the tray) hands the mouse to Windows, which swallows the button release, so
  the next press counted as part of the old gesture. A press now first gets the missing
  release.
- **Status bar spacing:** the two lines sat against the top border; they now have even
  padding above and below.

## [1.4.4] - 2026-12-08

### Changed

- **Top bar:** the tabs pick the widest style that leaves room for the firewall badge, mode menu
  and window buttons (number + icon + label, icon + label, or icons only with the label as a
  tooltip and the unread count as a corner badge), so a tab never runs under FIREWALL ON in a
  narrow window. New button look: a lighter fill with a grey underline on hover, a pressed
  state, the cyan underline for the current tab; the firewall badge and the mode menu are one
  height and sit as a pair.
- **Status bar on two lines:** service, uptime and capture with the current rates on the
  first; firewall, rights (ADMIN / READ-ONLY) and renderer with the version stamp on the second.
- **Inspector:** the open ports, live connections and connection history are compact striped
  tables that scroll inside their panels; the history fills the rest of the window; right-click
  a history row to copy its address.

### Fixed

- The Inspector lagged on an app with many remote ends: every frame it re-sorted the history
  (lower-casing names and parsing addresses in each comparison) and laid out every row. The
  history is now sorted once per refresh, only the visible rows are drawn and formatted, and
  an unchanged refresh no longer rebuilds anything.

### Performance

- Only the visible rows are laid out in the Graph page's Apps / Traffic / Hosts list and app
  table, the Usage list and the Firewall app list (thousands of hosts stay smooth); the
  Inspector's app picker is sorted once per apps refresh instead of every frame.
- Outside the Graph tab the window repaints on new data plus a 2 s tick instead of every
  500 ms.

## [1.4.3] - 2026-12-08

### Changed

- **Graph → Hosts, FIG.02 (APPS → HOST):** click any column header to sort by it (again to
  reverse; text columns start A→Z, numbers and times largest/newest first; default by total).
  Compact striped rows with aligned columns, right-aligned byte columns, a row count next to
  the live-connection count, and "Copy app path" in the right-click menu.

### Fixed

- FIG.02 on Graph → Hosts lagged with many entries: it laid out every row each frame and
  matched every row against every live connection. Only the visible rows are drawn now, and
  rows are matched and sorted once per refresh.

## [1.4.2] - 2026-12-08

### Added

- **Graph → Hosts: which app talked to the selected host.** Select a host and FIG.02 becomes
  **APPS → HOST**: every app that connected to it over the graph's span, per protocol and
  remote port, with traffic type, first and last seen, time with traffic, live connections
  (`OUT` when the app opened them; hover for local and remote end, state and PID) and
  downloaded / uploaded / total bytes. Click an app to show it on the graph, double-click or
  right-click to open it in the Inspector. Connections opened in the last minute show at once.
  Backed by a new read-only service request (`GetHostHistory`).

## [1.4.1] - 2026-12-07

### Changed

- **Inspector connection history:** click a column header to sort by it (click again to
  reverse; text columns start A→Z, numbers and times largest/newest first). A **Total** column
  was added, and the default order is by total.

### Fixed

- The Inspector's tables were cut off in a narrow window; they now scroll sideways inside their
  panels.

## [1.4.0] - 2026-12-07

An Inspector for tracing one app's connections, an app table under the graph, and live rates in
the footer.

### Added

- **Inspector tab** (Ctrl+5): everything one app does on the network. Its open ports (listening
  TCP sockets, bound UDP endpoints), its live connections, and its connection history over 1 hour,
  24 hours, 7 days, 30 days or all stored history: every remote host with address, hostname,
  protocol and port, traffic type, first and last seen, time with traffic, downloaded and
  uploaded. Open it by double-clicking an app (Graph, Usage, Firewall) or with **Inspect
  connections** in its right-click menu or the Firewall detail pane.
- **Graph FIG.02 lists every app** with its download, upload, total and share over the selected
  span (it showed only the apps active this second). Click filters the graph; double-click opens
  the Inspector.
- **Current total download and upload rate** in the footer.

### Changed

- The top bar switches to its compact form below 1360 px (was 1100 px), so the five tabs fit.

## [1.3.2] - 2026-12-07

### Fixed

- **Paste and copy in the app:** the GUI was built without clipboard support, so Ctrl+V did
  nothing in any text box (for example the VirusTotal API key) and Ctrl+C copied nothing. Both
  work now.

## [1.3.1] - 2026-12-07

Traffic types work again, an Internet / Local network split, and a draggable title bar.

### Fixed

- **Traffic types:** every connection showed as "Other". Remote ports from the Kernel-Network ETW
  events are big-endian and were read as little-endian (443 was stored as 47873). They are read
  correctly now, and the upgrade swaps the ports already stored, so history gets its HTTPS, DNS,
  QUIC, SMB, … breakdown back.

### Added

- **Internet / Local network** rows at the top of the graph's Traffic list, with their totals;
  each filters the graph (also `kraxctl graph --net wan|lan`).
- **Drag the window from the empty part of the top bar**, not only the logo; a double click
  there maximises or restores it.

## [1.3.0] - 2026-12-07

A kill switch for when the service stops, and a balanced Settings page.

### Added

- **Kill switch: block all connections while the service is stopped** (Settings → Firewall
  protection, off by default). When the Kraxwire service stops, or Windows shuts down with it
  running, its WFP filters are replaced by a loopback permit and a block for everything else, in
  every mode and even with the firewall off. The filters are persistent, so the block also holds
  after a reboot until the service starts and re-applies your rules. Uninstalling removes it.

### Changed

- **Settings layout:** the two columns are balanced by height (the sections keep their order;
  the left column ends where it holds about half), so the right side no longer runs far longer.

## [1.2.0] - 2026-12-06

Ask to Connect by default, a window without a title bar, faster tabs, and new firewall tools:
delete apps, allow local traffic, a startup gate, internet state toasts and VirusTotal lookups.

### Added

- **Delete an app from the firewall** (right-click or the detail pane, confirmed): its rules and
  WFP filters are removed and it leaves the list; usage history stays. If it connects again it is
  a new app, and Ask to Connect asks again. Also `kraxctl delete-app <path>` (administrators only).
- **Allow all local connections** (Settings → Firewall protection, off by default): traffic to
  loopback, 10/8, 172.16/12, 192.168/16, 169.254/16, multicast, broadcast, ::1, fe80::/10,
  fc00::/7 and ff00::/8 is never prompted or blocked, in every mode and even for blocked apps.
- **Block connections at startup until Kraxwire is ready** (off by default; needs Start with
  Windows): boot-time and persistent WFP filters let only loopback, DNS, DHCP, local traffic (if
  allowed), the essentials and Kraxwire through until the service has applied your rules.
- **Internet connection lost / restored** alerts with a toast each; the restored one says how long
  the outage lasted (10 s debounce; can be turned off under Alerts).
- **Analyse on VirusTotal** for any app (Firewall and Usage, right-click): detection counts, last
  analysis date and a link to the report; an upload for files VirusTotal does not know (over 32 MB
  through an upload URL); clear messages for a bad key and the rate limit. Your API key is stored
  encrypted with Windows DPAPI for your user.
- **Check for updates** in Settings, with an **Install** button that runs `kraxwire-update.exe`.
- **Browse…** next to the firewall essentials field (the native file dialog, `*.exe`).
- **Window buttons and edges:** minimise, maximise/restore and close at the top right; drag the
  logo to move the window, double-click it to maximise; resize from every edge.

### Changed

- **Ask to Connect is the default mode** for new installs and is listed first in the firewall
  page, the tray menu and the mode menu. Existing installs keep their mode.
- **No Windows title bar:** Kraxwire draws its own title area in its colours.
- **The app starts as administrator** (its manifest asks for it). Start with Windows starts it
  elevated without a UAC prompt; the read-only mode remains for other cases.
- `kraxwire-update.exe` is one of Kraxwire's own programs, so updates are never blocked or prompted.
- The website shows real screenshots and a "How the firewall works" section in the docs.

### Fixed

- **Switching Apps / Traffic / Hosts, Usage breakdowns, tabs and alert filters was slow** (up to
  about a second): the new view now draws on the next frame.
- **The firewall search box lost focus** after the first character.
- **Closing or dismissing an alert popup now marks the alert read** (one that times out stays unread).
- **Settings → Revert** did not undo unsaved edits.
- **The service no longer crashes when it stops** (an access violation logged by Windows on every
  stop since 1.0: a COM object was released after COM was shut down on its thread).

## [1.1.1] - 2026-12-06

System process no longer prompted in Ask to Connect.

### Fixed

- **No prompt for System in Ask to Connect.** System (PID 4: file sharing, NetBIOS, other kernel
  traffic) asked for permission on every connection, and answering did not help. Its permit was
  never installed in WFP; it now is, matched by the app id WFP reports for System.
- **System is always allowed** in Ask to Connect and Block All, even if it was removed from the
  essentials list. Drops for System, an essential app or Kraxwire itself never raise a prompt or
  an Ask alert.
- **Stale `system` rules are removed** when the service starts (left over from answering a System
  prompt in 1.1.0); other rules, history and settings are untouched.

## [1.1.0] - 2026-12-06

One installer exe, one updater exe, and a homepage that holds together at every width.

### Added

- **Single-exe installer** `Kraxwire-<ver>-setup.exe` (NSIS, built on Linux with the pinned
  `nsis.lock`): double-click, confirm UAC, done. The same exe installs and upgrades in place:
  it closes the app, stops the service, replaces the files, re-points and starts the service and
  keeps `%ProgramData%\Kraxwire` (rules, history, settings) and the logon task. Silent with `/S`
  (exit codes 0/2/3/4; a failed upgrade puts the previous version back), `/D=`, `/SITE=`,
  `/NOAUTOSTART`, `/NOUPDATETASK`. It registers the Apps & features entry (KruxSYS), the
  Start-menu shortcut, the "Kraxwire GUI" logon task and the daily "Kraxwire update" task.
- **Uninstaller** `uninstall.exe` (Apps & features): removes the service, every Kraxwire WFP filter,
  the sublayer and the provider, both tasks, the shortcut and the files. Data is kept unless you
  tick "Also delete my Kraxwire data" or pass `/PURGE`.
- **`kraxwire-update.exe`**, replacing `kraxwire-update.ps1`: the daily SYSTEM task (or a manual
  run) asks `/api/v1/version?arch=x64-setup` for a newer setup, downloads it into
  `%ProgramData%\Kraxwire\updates`, checks its size and SHA-256, runs it with `/S` and checks that
  the service reports the new version. Any failure leaves the installed version untouched and exits
  non-zero (documented codes; `--check` exits 10 when an update is available). Log:
  `%ProgramData%\Kraxwire\logs\update.log`.

### Changed

- **Homepage layout**: the Firewall, Alerts and Graph mocks are HTML grids now (no overlapping
  columns, the status dot beside its label, text never below 11 px); the phone header shows every
  link in a 3×2 grid instead of a hidden sideways strip; the hero readouts are 2×2 on phones and
  the meta line no longer orphans a word; the ninth feature card spans the two-column layout.
  `scripts/site-layout-check.mjs` checks all of it at 1920/1440/1024/768/390 px.
- Download, docs and privacy pages describe the setup.exe, the updater and its single request.
- The release server's `x64-setup` package is the setup.exe; `x64` stays the portable zip.

### Removed

- `Kraxwire-<ver>-setup.zip` and its scripts (`install.cmd`, `install.ps1`, `uninstall.*`) and
  `kraxwire-update.ps1`; kept under `scripts/legacy/` for reference, not shipped.

### Upgrading from 1.0.x

Run the 1.1.0 `setup.exe` once by hand. It finds the 1.0.x installation (made by `install.cmd`),
upgrades it in place with your data and logon task, and adds the Apps & features entry and the
automatic updater. The 1.0.x `kraxwire-update.ps1` cannot install an exe: pointed at a 1.1.0
server it stops with an error and changes nothing.

## [1.0.1] - 2026-12-06

The first release through the website's release server: the upgrade path v1.0.0 → v1.0.1 with the
stack updater and the Windows updater, and the same published releases surviving the redeploy.

### Added

- **Release 1.0.1** published through `scripts/publish-release.sh` into the releases volume; the
  stack redeployed with `scripts/auto-update.sh` (newest tag > recorded tag), and the published
  packages and the updater state (state/last-applied) survived the redeploy in the same volume.

### Changed

- `install.ps1` verifies every copied file against the package's SHA256SUMS before installing
  and prints the installed version and the site URL; `kraxwire-update.ps1` verifies the
  downloaded package's SHA-256 and every file inside it before running the installer.

## [1.0.0] - 2026-12-06

The first stable release: the KruxSYS restyle, the website and release server, and the installer and
updater as the update mechanism.

### Added

- **KruxSYS restyle** (restyle M1–M6): the brand tokens, Inter + Cascadia Mono, the shared widgets, the
  Kraxwire mark and tray states, the top bar with the firewall mode menu, Block All confirmation, the
  shortcuts (Ctrl+1…4, Ctrl+,, Esc) and the status bar; the Ask popup and toasts in the family style.
- **Website** (`kraxwire.kruxsys.com`): product site (home, download, changelog, docs, privacy, 404),
  served by a `web` service in `compose.yaml` together with `service.json`, `.env.example` and the
  `kraxwire-releases` volume; built from `site/` (nginx-unprivileged, pinned digests, hardened,
  `/healthz`, CSP, clean URLs).
- **Release server** on the website: `GET /api/v1/version?channel=…&arch=…`, `GET /api/v1/releases`,
  `/downloads/<ver>/` from the `kraxwire-releases` named volume; `scripts/release_manifest.py` stages a
  version from `dist/` and `scripts/release.sh` builds the release packages.
- **Release packages**: `Kraxwire-<ver>-setup.zip` (the whole release folder; unzip and run
  `install.cmd`) and `Kraxwire-<ver>-portable.zip` (the three binaries), both deterministic.
- **Installer as the all-in-one**: `install.ps1` upgrades in place (stops the service, copies the new
  files, re-points the service, keeps the data) and prints the site and the version.
- **Update scripts**: `scripts/win/kraxwire-update.ps1` (Windows client: checks the manifest, downloads
  the setup package, verifies the SHA-256 and re-runs the installer; `-Schedule` registers a scheduled
  task) and `scripts/auto-update.sh` (host-side stack updater for ai-pipe: newest tag > installed tag,
  re-runs `install.sh`, waits for healthy, records its state in the releases volume).

### Changed

- Version numbers are now one: the `VERSION` file, the workspace version and the published tag.
- `kraxwire-service install` re-points an existing service at a new folder, so an upgrade from another
  location works.

## [0.1.0] - 2026-12-06

The first working release: the whole product, verified end-to-end on a real Windows 11 VM.

### Added

- **kraxwire-core**: the shared logic — traffic aggregation, the database, rules, alert kinds, the
  usage report (72 unit tests).
- **Service** (`kraxwire-service.exe`, `KraxwireSvc`): ETW network capture (per-process, DNS-Client
  host names), the SQLite store with retention rollups, the WFP user-mode firewall with the three
  modes, Ask-to-Connect detection and prompts, alerts and toasts.
- **GUI** (`kraxwire.exe`): Graph (5 min…month, filters, hover), Usage (day/week/month, CSV export),
  Firewall (per-app IN/OUT switches, mode menu, reset), Alerts, Settings, tray icon, popups.
- **kraxctl**: the command-line client (status, live, usage, graph, apps, connections, alerts,
  adapters, mode, firewall, rule, rules, ask, snooze, recording, settings, events, reset).
- **Windows installer and uninstaller**: service install/re-point, logon task, Start-menu shortcut,
  `-Purge` data deletion, WFP cleanup.
- **Packaging** (`scripts/build-dist.sh`): MinGW cross-build with static CRT, the import gate,
  `dist/` with SHA256SUMS.
- **Acceptance**: the Windows VM runs of TESTING.md (M12), the Ask-delay measurement, the comparison
  boards, three full verification passes.

### Fixed

- Host names: DNS-Client ETW answers carry IPv4 as `::ffff:a.b.c.d`; canonical addresses + migration.
- Alerts detail pane kept inside the window; Firewall rows no longer re-sort under the pointer; the
  IN/OUT switches no longer shift when the status text grows; an app with a rule before its first
  stored traffic is never "known" anymore.
- Install upgrades: the service is re-pointed at the new folder; exe icon and first window size.