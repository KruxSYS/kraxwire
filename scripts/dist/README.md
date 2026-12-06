# Kraxwire

Kraxwire is a network monitor and per-app firewall for Windows 10/11 (x64), modelled on
GlassWire: a live traffic graph, usage history, alerts, a firewall with Click to Block,
Ask to Connect and Block All, and connection prompts. It runs fully locally: no account,
no cloud, no telemetry. Kraxwire is made by KruxSYS (https://kruxsys.com/).

Keyboard: Ctrl+1 … Ctrl+4 open Graph, Usage, Firewall and Alerts, Ctrl+, opens Settings, and Esc closes a
dialog, menu or detail pane. Switching to Block All always asks for confirmation first.

| File | What it is |
|---|---|
| `kraxwire.exe` | The app (graph, usage, firewall, alerts, settings, tray icon, popups) |
| `kraxwire-service.exe` | The Windows service `KraxwireSvc` (capture, storage, firewall, alerts) and its management commands |
| `kraxctl.exe` | Command-line client for scripts and diagnostics |
| `kraxwire-update.exe` | The updater (daily task; `--check` to see what it would do) |
| `uninstall.exe` | The uninstaller, written by the setup into the install folder (`/PURGE` also deletes the data) |
| `Kraxwire-<version>-setup.exe` | The installer: one file for a first install and every upgrade |
| `TESTING.md` | Step-by-step manual test script for Windows (release folder only) |
| `SHA256SUMS` | Checksums of the release files |

## Install

Run `Kraxwire-<version>-setup.exe` and confirm the UAC prompt. The wizard asks for two options
("Start Kraxwire at logon", "Check for updates daily") and, on a first install, the folder.
The setup:
- copies the files to `C:\Program Files\Kraxwire`;
- installs and starts the service `KraxwireSvc` (LocalSystem, automatic start, restarts on failure);
- registers the logon task **Kraxwire GUI**, which starts the app elevated and minimised to
  the tray at logon (the Settings page can switch it later);
- registers the daily task **Kraxwire update** (SYSTEM, 10:00), which runs `kraxwire-update.exe`;
- adds a Start-menu shortcut and the Apps & features entry, and starts the app.

Running a newer setup upgrades in place: it closes the app, stops the service, replaces the files
and starts the service again. Rules, history, settings and tasks are kept; if the new service does
not start, the previous version is put back. It also upgrades a Kraxwire 1.0.x installation made
with `install.cmd`.

Silent install: `Kraxwire-<version>-setup.exe /S` (add `/D=<folder>` last for another folder on a
first install, `/SITE=<url>` for another release server, `/NOAUTOSTART`, `/NOUPDATETASK`). Exit
codes: 0 ok, 2 precondition (not an administrator, not 64-bit Windows 10/11, another setup running),
3 a file is in use and nothing was changed, 4 the new service did not start and the previous version
was restored. The log is `%ProgramData%\Kraxwire\logs\setup.log`.

## Updates

`kraxwire-update.exe` asks the release server (https://kraxwire.kruxsys.com) for a newer setup,
checks its size and SHA-256 against the manifest, runs it silently and checks that the service
runs the new version. Any failure leaves the installed version as it was.

```
kraxwire-update.exe --check          # 0 up to date, 10 update available, 11 nothing published
kraxwire-update.exe                  # update now (elevated prompt)
schtasks /Run /TN "Kraxwire update"  # what the daily task does
```

Other exit codes: 1 usage/configuration, 2 network or manifest, 3 size/SHA-256 mismatch, 4 the
setup failed (version unchanged), 5 the service is not at the new version, 6 another update or setup
is running, 7 the setup was still running after 10 minutes (left to finish). The log is
`%ProgramData%\Kraxwire\logs\update.log`. To turn automatic updates off:
`schtasks /Delete /TN "Kraxwire update" /F`.

## Run

- **App**: Start menu → Kraxwire. Closing the window hides it to the tray (notification area).
  Use the tray icon to open it again, switch the firewall mode, snooze alerts, pause recording
  or exit. The tray icon shows the state: green (normal), red dot (unread alerts), grey
  (firewall off), red (Block All).
- **Views**: Graph (5 minutes to a month, filter by app, traffic type or host, hover for the
  apps active at that time), Usage (day/week/month/custom, by app, host or traffic type, CSV
  export), Firewall (modes, per-app IN/OUT blocking, details and connections), Alerts, Settings
  (gear icon).
- **Read-only mode**: started without administrator rights, the app can show everything but
  cannot change rules or answer prompts. It says so and offers **Restart as administrator**.
- **Service not running**: the app shows a banner with **Start service**.

### Service commands

Run from an elevated prompt in the install folder:

```
kraxwire-service.exe status        state, protocol, firewall and capture status
kraxwire-service.exe stop | start
kraxwire-service.exe install | uninstall
kraxwire-service.exe wfp-cleanup   emergency: remove every Kraxwire firewall filter
kraxwire-service.exe run           run in a console (debugging; stop the service first)
```

### kraxctl

```
kraxctl status | live [--seconds N] | apps | connections
kraxctl usage [--last 1h|7d] [--group app|host|type] [--dir in|out|both] [--net wan|lan|both]
kraxctl graph [--scale min5|h3|h24|week|month] [--app PATH] [--host IP] [--type NAME]
kraxctl mode click|ask|blockall|on|off      firewall on/off   reset
kraxctl rule allow|block|default|remove <path> [in|out|both]    rules
kraxctl ask [<id> allow|block|later [remember]]
kraxctl alerts [list] [--unread] [--type T] [--limit N]   alerts read|unread|delete <ids|all>
kraxctl settings [show] | settings alert <type> on|off | settings plan 10GB --period month
kraxctl snooze 1h|off      recording pause|resume      essentials <path>...
kraxctl events [--seconds N]
```

Read-only commands use the view pipe and work for any user. Changes need an elevated prompt
(control pipe). Exit codes: 0 ok, 1 error, 2 refused, 3 pipe access denied, 4 service not running.

## Firewall modes

| Mode | What it does |
|---|---|
| **Off** | No filters at all. Your rules are kept and come back when you turn it on. |
| **Click to Block** (default) | Everything may connect. Click an app's **IN** or **OUT** switch to block incoming or outgoing connections. |
| **Ask to Connect** | Apps that used the network before switching keep working. A never-seen app is blocked, and a prompt asks **Allow / Block / Ask later** (with "Remember my choice"; without it the answer lasts until the app exits, at most one hour). **Ask later** keeps the app blocked and asks again after 10 minutes. |
| **Block All** | All traffic is blocked except loopback (127.0.0.1/::1) and the *essentials* (System and svchost by default, for DNS/DHCP/network detection). Remote sessions are cut unless their program is on the essentials list. Per-app rules are paused and come back unchanged when you leave Block All. |

Kraxwire itself, the System process and Microsoft Defender (`MsMpEng.exe`) cannot be blocked.
Rules are Windows Filtering Platform filters under the Kraxwire provider. They persist, so a
blocked app stays blocked while the service is stopped and after a reboot. **Reset** on the
Firewall page (or `kraxctl reset`) removes all rules.

## Data

- `%ProgramData%\Kraxwire\kraxwire.db`: SQLite database (traffic history, apps, hosts,
  rules, alerts, settings). Per-minute detail is kept 7 days, hourly 90 days, daily forever,
  alerts 365 days; this can be changed in Settings → History.
- `%ProgramData%\Kraxwire\logs\service.log`, `setup.log`, `update.log`: service, setup and updater logs.
- `%ProgramData%\Kraxwire\updates\`: the updater's settings (`updater.json`) and downloads.
- Nothing is sent anywhere except the updater's daily version check (one GET to the release server,
  no identifiers). Host names come from the system's own DNS lookups.

## Uninstall

Settings → Apps → Installed apps → Kraxwire → Uninstall (or `uninstall.exe` in the install folder).
It closes the app and stops the service, then removes all Kraxwire firewall filters, the WFP
sublayer and provider, the service, both tasks, the shortcut and the program files. Your data in
`%ProgramData%\Kraxwire` is kept unless you tick "Also delete my Kraxwire data". Silently:
`uninstall.exe /S` (keeps the data) or `uninstall.exe /S /PURGE` (deletes it).

## Troubleshooting

| Problem | What to do |
|---|---|
| An app or the whole PC has no network after a test | `kraxctl mode click`, then `kraxctl rules` and `kraxctl rule remove <path>`. As a last resort: `kraxwire-service.exe stop` and `kraxwire-service.exe wfp-cleanup` (removes every Kraxwire filter; rules are re-applied at the next start). |
| "The Kraxwire service is not running" | Click **Start service**, or `kraxwire-service.exe start`. See `service.log`. |
| The app says **Read-only** | It was started without administrator rights: **Restart as administrator**. The logon task starts it elevated. |
| No connection prompt in Ask to Connect | `kraxctl ask` lists pending prompts. A prompt closed with ✕ returns with the next request. Prompts are not shown for apps with a rule (`kraxctl rules`). |
| No alert popups | Check Settings → Notifications (popups on, not snoozed) and Settings → Alerts (type enabled). Alerts are still stored while snoozed. |
| Hosts show only IP addresses | `kraxctl status` lists the host-name counters under `dns` (DNS events seen, answers stored, lookups hit/missed, the last answers and misses). Connections that never used DNS (incoming, or to a raw IP) keep their IP. For a per-answer log, add `KRAXWIRE_DEBUG_DNS=1` to the service's environment and restart it. |
| Blank or flickering window | The app uses Direct3D 12 (wgpu) by default and falls back to OpenGL by itself if that fails; to force one, start `kraxwire.exe --renderer glow` or `--renderer wgpu` (or set `KRAXWIRE_RENDERER`). |
| Tray icon does not react | Run `set KRAXWIRE_DEBUG_TRAY=1` and start the app from that prompt; tray events go to `%TEMP%\kraxwire-tray.log`. |
| Usage looks too low | Data is attributed per process from ETW; `kraxctl adapters --last 1h` shows the adapter counters for comparison (expect within about 10 %). |

## Licences

Kraxwire is MIT licensed. It bundles the fonts Inter and Cascadia Mono (SIL Open Font License 1.1)
and a symbols subset of DejaVu Sans (Bitstream Vera/DejaVu licence), embedded in
`kraxwire.exe`. It uses no GlassWire code or assets.
