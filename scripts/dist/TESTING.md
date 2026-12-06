# Kraxwire manual test script (Windows 10/11 x64)

Run the steps in order on a test PC or VM, signed in as an administrator. Every step has the
exact commands and a **Pass** condition. The column "In development" says where the check
passed on the developer's Windows 11 VM (build 26200, evidence in `progress.md`, milestone M12
= the full run of this script with the release package on 2026-12-06).

Steps 7–10 and 13 change networking for the whole machine. Do them only on a machine nobody
else is using, and arm the **safety net** (step 0.3) first.

| Step | Covers | In development |
|---|---|---|
| 1 | Package integrity, system-DLL imports | verified M12 |
| 2 | Install, service, logon task, shortcut | verified M12 (fresh install and upgrade) |
| 3 | Pipes and elevation (View vs Ctl) | verified M4, M12 |
| 4 | Graph shows curl within ~2 s | verified M12 (GUI + kraxctl) |
| 5 | Usage within ±10 % of adapter counters | verified M12 (4.6 %) |
| 6 | History survives service restart and reboot | verified M6, M12 |
| 7 | Block / unblock curl (GUI and kraxctl) | verified M12 |
| 8 | Blocked while the service is stopped (fail-closed) | verified M7 |
| 9 | Ask to Connect: popup, Allow, Block, stacking, one alert per prompt (A5) | verified M12 |
| 10 | Block All: loopback works, rules restored | verified M7, M12 |
| 11 | Off and Reset | verified M7, M12 |
| 12 | Alerts A1, A2, A3, hosts, type toggle, snooze | verified M8, M12 |
| 13 | Connectivity lost/restored (A4) | verified M12 |
| 14 | Toasts on real Windows | verified M12 |
| 15 | Tray icon, menu and clicks | verified M12 |
| 16 | GUI renderer on the target (wgpu / glow) | verified M12 (glow unavailable on the VM, falls back to wgpu) |
| 17 | Read-only GUI (not elevated) | verified M12 |
| 18 | Start the service from the GUI | verified M12 |
| 19 | Start with Windows | verified M12 (toggle; autostart after reboot) |
| 20 | Rules and blocking survive a reboot | verified M12 |
| 21 | Uninstall leaves no WFP objects | verified M12 (with and without -Purge) |
| 22 | System monitors A7–A12 (DNS, proxy, ARP, adapters, RDP, firewall state) | A7, A8, A9, A12 verified M12; A10 needs an adapter plugged in/out; A11 needs a second machine |
| 23 | Keyboard shortcuts and window sizes (restyle) | verified 2026-12-06 on the Windows VM (restyle M7) |

## 0. Preparation

0.1 Open **PowerShell as administrator** and stay in it, unless a step says otherwise:

```powershell
$K = "C:\Program Files\Kraxwire"
$env:Path += ";$K"
mkdir C:\KraxTest -Force | Out-Null; cd C:\KraxTest
```

0.2 Find the program your remote session depends on (RDP: `svchost.exe`, which is already
essential; SSH: `C:\Windows\System32\OpenSSH\sshd.exe`; other tools: their exe). Step 10
adds it to the essentials list.

0.3 **Safety net** (before steps 7–10 and 13). This one-shot task runs as SYSTEM in 5 minutes and
puts the firewall back to Click to Block with the adapter enabled, even if you lose the session:

```powershell
function Arm-SafetyNet([int]$Minutes = 5) {
  $cmd = "& '$K\kraxctl.exe' --pipe ctl mode click; & '$K\kraxctl.exe' --pipe ctl firewall on; " +
         "Get-NetAdapter | Where-Object Status -eq 'Disabled' | Enable-NetAdapter -Confirm:`$false"
  $a = New-ScheduledTaskAction -Execute powershell.exe -Argument "-NoProfile -Command `"$cmd`""
  $t = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes($Minutes)
  Register-ScheduledTask KraxwireTestSafetyNet -Action $a -Trigger $t -User SYSTEM -RunLevel Highest -Force | Out-Null
  "safety net armed for $((Get-Date).AddMinutes($Minutes).ToString('HH:mm:ss'))"
}
function Disarm-SafetyNet { Unregister-ScheduledTask KraxwireTestSafetyNet -Confirm:$false -ErrorAction SilentlyContinue }
```

If something goes badly wrong, this always restores network access:
`kraxwire-service stop; kraxwire-service wfp-cleanup`.

## 1. Package integrity

```powershell
cd <the folder with the downloads>
Get-Content SHA256SUMS | ForEach-Object {
  $h, $f = $_ -split '\s+', 2; $f = $f.TrimStart('*')
  if (Test-Path $f) { "{0}  {1}" -f ((Get-FileHash $f -Algorithm SHA256).Hash.ToLower() -eq $h), $f } }
(Get-Item .\Kraxwire-*-setup.exe).VersionInfo | Format-List CompanyName, ProductName, ProductVersion
```

**Pass**: every line starts with `True`; the setup's version info says KruxSYS, Kraxwire and the
release version. (Imports: `x86_64-w64-mingw32-objdump -p` lists only Windows system DLLs for all
four exes; `build-dist.sh` checks this.)

## 2. Install

Double-click `Kraxwire-<version>-setup.exe`, confirm UAC, keep both options, Next → Install → Finish
with "Start Kraxwire" ticked. (Silent: `.\Kraxwire-<version>-setup.exe /S; $LASTEXITCODE` → 0.)

```powershell
$K = 'C:\Program Files\Kraxwire'
Get-Service KraxwireSvc | Format-List Name, Status, StartType
(Get-CimInstance Win32_Service -Filter "Name='KraxwireSvc'").PathName
Get-ScheduledTask -TaskName 'Kraxwire GUI', 'Kraxwire update' | Select-Object TaskName, State, @{n='User';e={$_.Principal.UserId}}, @{n='RunLevel';e={$_.Principal.RunLevel}}
Test-Path "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Kraxwire.lnk"
Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\Kraxwire' | Format-List DisplayName, DisplayVersion, Publisher, UninstallString
& "$K\kraxwire-service.exe" status
& "$K\kraxwire-update.exe" --check; $LASTEXITCODE
```

**Pass**: the service is Running and Automatic, with path `"C:\Program Files\Kraxwire\kraxwire-service.exe" --service`;
"Kraxwire GUI" runs as you with RunLevel `Highest`, "Kraxwire update" as `SYSTEM`; the shortcut exists; Apps & features
shows Kraxwire, the version and KruxSYS; `status` prints the version, `firewall on (wfp (N filters))` and `capture: etw (…)`;
`--check` exits 0 (up to date); the Kraxwire window opened and a Kraxwire icon is in the notification area.

## 2b. Upgrade and updates

- **Upgrade in place:** with a rule in place (`kraxctl rule block C:\Windows\System32\curl.exe out`), run a newer
  setup with `/S`. **Pass**: exit 0, the service runs the new version (`kraxwire-service status`), `kraxctl rules` still
  lists the rule, both tasks still exist, `%ProgramData%\Kraxwire\logs\setup.log` ends with "is installed".
- **From 1.0.x:** on a machine with 1.0.x installed by `install.cmd`, run the new setup once. **Pass**: as above, plus
  `install.ps1`/`uninstall.ps1` are gone from the install folder and the Apps & features entry and the
  "Kraxwire update" task exist.
- **Updater:** when a newer version is published, `kraxwire-update.exe --check` exits 10; `schtasks /Run /TN "Kraxwire update"`
  then updates (task Last Result 0, the service at the new version, `update.log` shows "size and SHA-256 match the
  manifest" and "updated"); a second run exits 0 ("up to date").

## 3. Pipes and elevation

```powershell
kraxctl status                                  # view pipe, works
runas /trustlevel:0x20000 "cmd /c `"$K\kraxctl.exe`" status > C:\KraxTest\view.txt 2>&1"
runas /trustlevel:0x20000 "cmd /c `"$K\kraxctl.exe`" mode click > C:\KraxTest\ctl.txt 2>&1 & echo %errorlevel% >> C:\KraxTest\ctl.txt"
Get-Content C:\KraxTest\view.txt, C:\KraxTest\ctl.txt
```

**Pass**: the basic-user `status` prints the JSON status (`"pipe_kind": "View"`); the basic-user
`mode click` is denied (message "control pipe … access denied" / "refused", exit code 2 or 3).

## 4. Graph shows curl within about 2 s

1. Open Kraxwire → **Graph**, scale **5 Minutes**.
2. In the admin prompt: `kraxctl live --seconds 15` in one window, and in a second window
   `curl.exe -o NUL https://proof.ovh.net/files/100Mb.dat`.

**Pass**: within 2 s of the download starting, `kraxctl live` shows `c:\windows\system32\curl.exe` as
the top app and the graph shows an incoming (amber) area. `curl.exe` is listed in **Active now** and in
the Apps list on the left, and hovering the peak lists curl.exe in the bubble.

## 5. Usage within ±10 % of the adapter counters

```powershell
while ((Get-Date).Second -ne 0) { Start-Sleep -Milliseconds 200 }
$from = [DateTimeOffset]::Now.ToUnixTimeSeconds(); $to = $from + 120
curl.exe -s -o NUL https://proof.ovh.net/files/100Mb.dat
while ([DateTimeOffset]::Now.ToUnixTimeSeconds() -lt $to + 35) { Start-Sleep 1 }
kraxctl usage --since $from --until $to --net wan
kraxctl adapters --since $from --until $to
```

**Pass**: the `usage` "in" total and the adapter `bytes_in` differ by at most 10 %.
(Development: 100.1 MB stored vs 105,354,859 B on the adapter, ≈5 %.)

## 6. History survives a restart

```powershell
kraxctl usage --since $from --until $to | Select-Object -First 2
kraxwire-service stop; kraxwire-service start
kraxctl usage --since $from --until $to | Select-Object -First 2
```

**Pass**: both outputs are identical. Reboot the PC, run the same `usage` command, and the output is
still identical (step 20 combines this with rule persistence).

## 7. Block and unblock curl

```powershell
Arm-SafetyNet
curl.exe -s -o NUL -w "%{http_code}`n" --max-time 8 https://example.com        # 200
```

In the app: **Firewall** → find `curl.exe` (All apps, or search "curl") → click **OUT** (it turns red).

```powershell
curl.exe -s -o NUL -w "%{http_code}`n" --max-time 8 https://example.com; $LASTEXITCODE   # 000 / 7
```

Click **OUT** again (grey), run curl again → `200`. Repeat with kraxctl:

```powershell
kraxctl rule block C:\Windows\System32\curl.exe out ; curl.exe -s -o NUL --max-time 8 https://example.com; $LASTEXITCODE
kraxctl rule remove C:\Windows\System32\curl.exe   ; curl.exe -s -o NUL --max-time 8 https://example.com; $LASTEXITCODE
Disarm-SafetyNet
```

**Pass**: exit code 7 (couldn't connect) while blocked, 0 / HTTP 200 after unblocking, for both the
GUI switch and kraxctl. The Status column shows the badge **BLOCKED OUT** (tooltip "Outgoing blocked") while blocked.

## 8. Blocked while the service is stopped

```powershell
Arm-SafetyNet
kraxctl rule block C:\Windows\System32\curl.exe out
kraxwire-service stop
curl.exe -s -o NUL --max-time 8 https://example.com; $LASTEXITCODE        # 7
kraxwire-service start
curl.exe -s -o NUL --max-time 8 https://example.com; $LASTEXITCODE        # 7
kraxctl rule remove C:\Windows\System32\curl.exe; Disarm-SafetyNet
```

**Pass**: exit code 7 both while stopped and after the restart. `service.log` shows `WFP reconciled: … 0 removed`.

## 9. Ask to Connect (prompt, Allow, Block, stacking, A5)

```powershell
Arm-SafetyNet 8
Copy-Item C:\Windows\System32\curl.exe C:\KraxTest\curl_a.exe
Copy-Item C:\Windows\System32\curl.exe C:\KraxTest\curl_b.exe
Copy-Item C:\Windows\System32\curl.exe C:\KraxTest\curl_c.exe
kraxctl mode ask
```

9.1 Close the main window (it hides to the tray). Then `C:\KraxTest\curl_a.exe -s -o NUL --max-time 5 https://example.com`.
**Pass**: exit code 7, and within about 2 s a **connection prompt** appears at the bottom right even though
the main window is hidden. It shows "ASK / ↑ OUTGOING CONNECTION", `curl_a.exe` with its icon, the publisher
(or an UNSIGNED badge), the path, "TO example.com" (or the IP), IP:443, and **Allow** / **Block** (same size, both
outlined) with "Ask later" and the "Remember my choice" switch below.
It has no taskbar button.

9.2 Run `curl_b.exe` and `curl_c.exe` the same way. **Pass**: the prompt shows "1 of 3", and ‹ › switches
between them.

9.3 For curl_a click **Allow** (Remember ticked), then run `curl_a.exe` again. **Pass**: HTTP 200.
`kraxctl rules` shows curl_a with `out Allow, origin Ask`.

9.4 For curl_b click **Block** (Remember ticked), then run it twice. **Pass**: exit code 7 both times and
**no new prompt** for curl_b.

9.5 For curl_c click **Ask later**. **Pass**: it stays blocked and no prompt appears for 10 minutes.

9.6 (A5)
```powershell
Copy-Item C:\Windows\System32\curl.exe C:\KraxTest\curl_d.exe
1..3 | % { C:\KraxTest\curl_d.exe -s -o NUL --max-time 5 https://example.com; Start-Sleep 1 }
kraxctl ask
kraxctl alerts --type ask --limit 3
```
**Pass**: one queue entry for curl_d with `attempts` 3 or more (every address curl tries counts; example.com
has two IPv4 addresses, so 6 is normal), and exactly **one** "Outgoing connection" alert for curl_d.

```powershell
kraxctl mode click
foreach ($n in 'a','b','c','d') { kraxctl rule remove "C:\KraxTest\curl_$n.exe" }
Disarm-SafetyNet
```

## 10. Block All

```powershell
Arm-SafetyNet
$before = kraxctl rules | Out-String
kraxctl essentials system "$env:SystemRoot\system32\svchost.exe" C:\Windows\System32\OpenSSH\sshd.exe   # + your remote tool (0.2)
$job = Start-Job { $l=[System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback,18081); $l.Start()
  for($i=0;$i -lt 3;$i++){ $c=$l.AcceptTcpClient(); $s=$c.GetStream(); $b=[byte[]]::new(1024); [void]$s.Read($b,0,1024)
  $r=[Text.Encoding]::ASCII.GetBytes("HTTP/1.0 200 OK`r`nContent-Length: 2`r`n`r`nok"); $s.Write($r,0,$r.Length); $c.Close() }; $l.Stop() }
kraxctl mode blockall
curl.exe -s -o NUL --max-time 8 https://example.com; $LASTEXITCODE                       # 7
curl.exe -s -o NUL -w "%{http_code}`n" --max-time 8 http://127.0.0.1:18081/             # 200
Resolve-DnsName example.com -DnsOnly | Select-Object -First 1                            # resolves
```

From another machine, open a new remote session (RDP/SSH). **Pass**: it works. The tray icon turns red and the
top bar shows the red **BLOCK ALL** badge with "Mode: Block All".

In the app, Block All always asks first (restyle, 2026-12-06): the top-bar **Mode** menu → Block All…, the
Firewall page's mode switch, and tray Firewall ▸ Block All… all open the "Block all network traffic?"
confirmation (the tray brings the window to the front with it). **Pass**: Cancel leaves the mode unchanged.

```powershell
kraxctl mode click
$after = kraxctl rules | Out-String
kraxctl essentials system "$env:SystemRoot\system32\svchost.exe"
Stop-Job $job; Remove-Job $job -Force; Disarm-SafetyNet
($before -replace '"essentials"[^\]]*\]','') -eq ($after -replace '"essentials"[^\]]*\]','')
```

**Pass**: external curl exit 7, loopback HTTP 200, DNS resolves, the remote session survives, and the last
line prints `True` (the rule list is identical before and after).

## 11. Off and Reset

```powershell
Arm-SafetyNet
kraxctl rule block C:\Windows\System32\curl.exe out
kraxctl firewall off ; curl.exe -s -o NUL --max-time 8 https://example.com; $LASTEXITCODE   # 0
kraxctl firewall on  ; curl.exe -s -o NUL --max-time 8 https://example.com; $LASTEXITCODE   # 7
kraxctl reset        ; curl.exe -s -o NUL --max-time 8 https://example.com; $LASTEXITCODE   # 0
(kraxctl rules | ConvertFrom-Json).rules.Count                                               # 0
Disarm-SafetyNet
```

**Pass**: as in the comments. In the app, **FIREWALL OFF** shows "The firewall is off…".

## 12. Alerts

```powershell
kraxctl settings debounce 5
# A1 new app
$e = "C:\KraxTest\a1_$(Get-Date -Format HHmmss).exe"; Copy-Item C:\Windows\System32\curl.exe $e
& $e -s -o NUL https://example.com; Start-Sleep 5; kraxctl alerts --type new-app --limit 2
# A2 executable changed (wait for the 60 s re-check)
Start-Sleep 62; $fs=[IO.File]::Open($e,'Append'); $fs.Write([byte[]]::new(64),0,64); $fs.Close()
& $e -s -o NUL https://example.com; Start-Sleep 5; kraxctl alerts --type app-changed --limit 3
# A6 hosts, with the type off and on
$h="$env:SystemRoot\System32\drivers\etc\hosts"; $orig=[IO.File]::ReadAllBytes($h)
kraxctl settings alert hosts off; Add-Content $h "`r`n# kraxwire test"; Start-Sleep 7; [IO.File]::WriteAllBytes($h,$orig); Start-Sleep 7
kraxctl alerts --type hosts --limit 5
kraxctl settings alert hosts on;  Add-Content $h "`r`n# kraxwire test"; Start-Sleep 7; [IO.File]::WriteAllBytes($h,$orig); Start-Sleep 7
kraxctl alerts --type hosts --limit 5
# A3 data plan
kraxctl settings plan 1MB --period day; Start-Sleep 13; kraxctl alerts --type data-plan --limit 4
curl.exe -s -o NUL https://proof.ovh.net/files/1Mb.dat; Start-Sleep 13; kraxctl alerts --type data-plan --limit 4
kraxctl settings plan off
```

**Pass**:
- A1: "… initiated its first network connection to example.com" for the a1_ exe.
- A2: "executable changed" and "is no longer signed".
- Hosts: no new alert while the type is off; two new alerts (edit and revert) when it is on.
- A3: one "Nearing traffic limit" (75 %) and one "Traffic limit reached" (100 %), not repeated after more traffic.

## 13. Connectivity lost and restored (A4)

This cuts the network for about 20 s, so arm the safety net, which also re-enables disabled adapters. A remote
session drops and reconnects; run it from the console if you can. On the developer VM:
`scripts\vm\alerts-test-connectivity.ps1`, then after about 60 s `alerts-test-connectivity-check.ps1`.

```powershell
Arm-SafetyNet 3
$nic = (Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object -First 1).Name
Disable-NetAdapter -Name $nic -Confirm:$false; Start-Sleep 20; Enable-NetAdapter -Name $nic -Confirm:$false
Start-Sleep 30
kraxctl alerts --type internet --limit 4
Disarm-SafetyNet
```

**Pass**: one "Internet connection was lost." and one "Internet connection now available." alert (Logs severity),
each about 5–7 s (the default 5 s debounce plus detection) after the change.

## 14. Toasts on real Windows

1. Settings → Notifications: popups on, duration 8 s, not snoozed.
2. Edit and revert the hosts file as in step 12.

**Pass**:
- A "System file changed" popup appears bottom-right, above the taskbar. It is always on top, has no taskbar button and doesn't take focus.
- It disappears after about 8 s; hovering keeps it.
- Clicking it opens the main window on **Alerts** and marks the alert read.
- More than three alerts stack three high and the rest follow.

3. Tray → Snooze alerts → 1 hour, then edit and revert hosts again. **Pass**: no popup, but the alerts are in the list (unread).
   Tray → Snooze alerts → Off.

## 15. Tray icon, menu and clicks

**Pass for each**:
- The icon is the Kraxwire mark (dark square, cyan corner brackets, K with a cyan trace). It shows a red LED with unread alerts, turns grey with the firewall off (`kraxctl firewall off`), red in Block All, and shows orange pause bars while recording is paused (and nothing is unread). The tooltip names the mode and the unread count.
- Right-click opens: Show/Hide Kraxwire, Firewall ▸ (On, Off, Click to Block, Ask to Connect, Block All…; the current ones are ticked), Snooze alerts ▸ (1 hour … 1 month, Off), Pause recording, Settings…, Exit.
- Firewall ▸ Ask to Connect switches the mode (top bar and `kraxctl status`). Switch back with Click to Block.
- Firewall ▸ Block All… (also with the window minimised or hidden) brings the window to the front with the Block All confirmation open. Cancel: the mode stays as it was.
- Pause recording: `kraxctl settings` shows `"incognito": true`, the graph stays live, and no new usage is stored during that time. Untick it again.
- Settings… opens the Settings page.
- Left-click the icon: the hidden window reappears. Closing the window (✕) hides it again; the process keeps running.
- Exit closes the app (the service keeps running: `kraxwire-service status`).
- If the icon does not react: `set KRAXWIRE_DEBUG_TRAY=1`, start `kraxwire.exe` from that prompt, click, and check `%TEMP%\kraxwire-tray.log`.

## 16. Renderer

Start `kraxwire.exe` (wgpu with Direct3D 12, the default on Windows), then `kraxwire.exe --renderer glow`.
**Pass**: both draw the full UI; the renderer actually used is named in the status bar's tooltip (hover the build line on the right) and in Settings → 08 About. If one cannot start, the
other is used instead (on the developer VM, without a GPU driver, glow fell back to "wgpu Dx12 – Microsoft
Basic Render Driver").

## 17. Read-only GUI

Exit the app (tray → Exit). Start a non-elevated copy: `runas /trustlevel:0x20000 "C:\Program Files\Kraxwire\kraxwire.exe"`.
**Pass**: an orange "Read-only" banner with **Restart as administrator** (the top-bar Mode menu offers it too);
Settings controls are disabled and show a READ-ONLY badge; firewall switches are disabled with the tooltip "Needs
administrator rights". With step 9's setup, the prompt shows "Restart as administrator" instead of the buttons.

## 18. Start the service from the app

`kraxwire-service stop`, then look at the app. **Pass**: the top bar shows **SERVICE OFFLINE** and the page shows
"The Kraxwire service is not running" with a **Start service** button. Click it and confirm UAC. **Pass**: the
service runs (`Get-Service KraxwireSvc`) and the page returns.

## 19. Start with Windows

Settings → General → untick and tick **Start with Windows**, checking `Get-ScheduledTask 'Kraxwire GUI'` each time
(gone / present). Sign out and back in. **Pass**: the app starts minimised to the tray, elevated (no Read-only banner when opened).

## 23. Keyboard and look (restyle, 2026-12-06)

In the app: **Ctrl+1 … Ctrl+4** open Graph, Usage, Firewall and Alerts; **Ctrl+,** opens Settings; **Esc** closes
a dialog or menu, then the Alerts/Firewall detail pane, and leaves Settings for the previous tab. Every tab and icon
button has a hover and focus state and a tooltip. Resize the window to its minimum (900×560) and maximise it.
**Pass**: nothing is clipped or overlaps; the status bar stays at the bottom.

## 20. Reboot persistence

```powershell
kraxctl rule block C:\Windows\System32\curl.exe out
kraxctl usage --last 1d | Select-Object -First 1
Restart-Computer
# after the reboot, in an admin prompt:
curl.exe -s -o NUL --max-time 8 https://example.com; $LASTEXITCODE        # 7
kraxctl rules; kraxctl usage --last 1d | Select-Object -First 1
kraxctl rule remove C:\Windows\System32\curl.exe
```

**Pass**: curl is still blocked after the reboot, the rule is listed, the usage total is at least the value from before
the reboot, and the app was started at logon (step 19).

## 21. Uninstall

Settings → Apps → Installed apps → Kraxwire → Uninstall (or `& "$K\uninstall.exe" /S`; add `/PURGE` to delete the
data; the uninstaller returns at once and finishes in the background, so wait a few seconds before checking).

```powershell
Get-Service KraxwireSvc -ErrorAction SilentlyContinue                 # nothing
Get-ScheduledTask 'Kraxwire GUI', 'Kraxwire update' -ErrorAction SilentlyContinue   # nothing
netsh wfp show filters file=C:\KraxTest\filters.xml | Out-Null
netsh wfp show state   file=C:\KraxTest\state.xml   | Out-Null
Select-String -Path C:\KraxTest\filters.xml, C:\KraxTest\state.xml `
  -Pattern '3f067226-eb38-445c-b77b-865aaa5347d7|4ee69159-2c21-4fab-b156-307ea01e02e0|Kraxwire' | Measure-Object
Test-Path "C:\Program Files\Kraxwire"; Test-Path "$env:ProgramData\Kraxwire"
```

**Pass**: the uninstaller ends with "Kraxwire is uninstalled: no service, no WFP filters left"; no service
(`sc query KraxwireSvc` → 1060) and no tasks; the `Select-String` count is **0**; the program folder is gone and Apps &
features no longer lists Kraxwire; the data folder is gone only with `/PURGE`. Finally remove `C:\KraxTest`.

## 22. System monitors (A7–A12)

These change system settings for a few seconds and then revert them; arm the safety net. They
were not run on the developer VM because each one is a VM-wide change; the diff logic is
covered by unit tests (`a7_…` to `a12_…`).

```powershell
Arm-SafetyNet
$if  = (Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object -First 1).Name
$ifx = (Get-NetAdapter -Name $if).ifIndex
# A7 DNS servers
$old = (Get-DnsClientServerAddress -InterfaceAlias $if -AddressFamily IPv4).ServerAddresses
Set-DnsClientServerAddress -InterfaceAlias $if -ServerAddresses 1.1.1.1; Start-Sleep 8
if ($old) { Set-DnsClientServerAddress -InterfaceAlias $if -ServerAddresses $old } else { Set-DnsClientServerAddress -InterfaceAlias $if -ResetServerAddresses }
Start-Sleep 8; kraxctl alerts --type dns --limit 3
# A8 proxy (WinHTTP)
netsh winhttp set proxy 10.255.255.1:3128; Start-Sleep 8; netsh winhttp reset proxy; Start-Sleep 8
kraxctl alerts --type proxy --limit 3
# A9 ARP: a static neighbour on an UNUSED address of your LAN, then a different MAC for it
$ip = '192.168.1.250'   # change to an unused address in your subnet
New-NetNeighbor -InterfaceIndex $ifx -IPAddress $ip -LinkLayerAddress '02-00-00-00-00-01' -State Permanent | Out-Null; Start-Sleep 8
Remove-NetNeighbor -InterfaceIndex $ifx -IPAddress $ip -Confirm:$false
New-NetNeighbor -InterfaceIndex $ifx -IPAddress $ip -LinkLayerAddress '02-00-00-00-00-02' -State Permanent | Out-Null; Start-Sleep 8
Remove-NetNeighbor -InterfaceIndex $ifx -IPAddress $ip -Confirm:$false
kraxctl alerts --type arp --limit 3
# A12 Windows Firewall profile
Set-NetFirewallProfile -Profile Public -Enabled False; Start-Sleep 8
Set-NetFirewallProfile -Profile Public -Enabled True;  Start-Sleep 8
kraxctl alerts --type security --limit 3
Disarm-SafetyNet
```

A11: sign in to this PC over Remote Desktop from another machine, sign out, then run
`kraxctl alerts --type rdp --limit 3`. A10: plug a USB network adapter in and out, then run
`kraxctl alerts --type devices --limit 4`.

### A10 and A11: implemented and unit-tested, not verifiable in the development environment

- **A10 (Device list monitor, adapter added/removed)** is implemented (the service diffs the physical,
  non-filter interfaces of `GetIfTable2`) and covered by the unit test `a10_adapter_added_and_removed`.
  It could not be verified on the developer VM: the VM's only NIC is a virtual VirtIO adapter whose
  hardware cannot be hot-plugged from inside the guest, and disabling it does not count as a removal
  (Windows keeps a disabled adapter in the interface table; checked in M12 step 13). Verifying it needs
  a USB network adapter plugged in and out, or a NIC hot-added by the hypervisor.
- **A11 (RDP detection)** is implemented (WTS session enumeration and notifications) and covered by the
  unit test `a11_rdp_login_and_logout`. It could not be verified because it needs a Remote Desktop
  login from a second machine; the development environment reaches the VM only over SSH and its
  console, and has no RDP client host on the VM's network.

**Pass**:
- A7: one "DNS server settings changed" for the change and one for the revert.
- A8: "Proxy settings changed" for `WinHTTP: proxy 10.255.255.1:3128` and for its removal.
- A9: "ARP table content changed" with the old and the new MAC for `$ip`.
- A12: "Windows Firewall (Public)" is now off, then on.
- A11: "RDP connected" and "RDP disconnected" (Logs severity).
- A10: "Device … was removed/added" when a network adapter is plugged in or out (a USB adapter, for
  example). Disabling an adapter (step 13) does not count: Windows keeps it in the interface list.
