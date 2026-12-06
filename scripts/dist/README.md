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
| `install.ps1` / `install.cmd` | Installer (asks for administrator rights) |
| `uninstall.ps1` / `uninstall.cmd` | Uninstaller (`-Purge` also deletes the data) |
| `TESTING.md` | Step-by-step manual test script for Windows |
| `SHA256SUMS.txt` | Checksums of these files |

## Install

1. Copy this folder to the PC (for example to `Downloads\Kraxwire`).
2. Double-click `install.cmd`, or run `powershell -ExecutionPolicy Bypass -File install.ps1`.
   Confirm the UAC prompt.

The installer:
- copies the files to `C:\Program Files\Kraxwire` (`-InstallDir` to change);
- installs and starts the service `KraxwireSvc` (LocalSystem, automatic start, restarts on failure);
- registers the logon task **Kraxwire GUI**, which starts the app elevated and minimised to
  the tray at logon (`-NoAutostart` to skip; the Settings page can switch it later);
- creates a Start-menu shortcut (`-NoStartMenu` to skip) and starts the app (`-NoLaunch` to skip).

Running it again upgrades in place: it stops the service, copies the new files and starts it
again. Rules, history and settings are kept.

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
- `%ProgramData%\Kraxwire\logs\service.log`: service log.
- Nothing is sent anywhere. Host names come from the system's own DNS lookups.

## Uninstall

`uninstall.cmd` (or `uninstall.ps1`) closes the app and stops the service. It then removes all
Kraxwire firewall filters, the WFP sublayer and provider, the service, the logon task, the
shortcut and the program folder, and checks that no Kraxwire WFP objects are left. Add
`-Purge` to delete `%ProgramData%\Kraxwire` too; by default the data is kept.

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

Kraxwire is MIT licensed. It bundles the fonts Roboto and Oswald (SIL Open Font License 1.1)
and a symbols subset of DejaVu Sans (Bitstream Vera/DejaVu licence), embedded in
`kraxwire.exe`. It uses no GlassWire code or assets.
