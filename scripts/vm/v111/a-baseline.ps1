# 1.1.1 VM proof, step A (baseline on 1.1.0): reproduce the System prompt in Ask to connect and
# capture the raw app id WFP reports for System (PID 4) from `netsh wfp show netevents`.
# A watchdog (fw-watchdog.ps1, killed by PID only) reverts to Click to block if this stops early.
# Leaves a `system` rule (answer allow + remember) for the 1.1.1 stale-rule cleanup check.
$ErrorActionPreference = "Continue"
$W = "C:\pipeline\kraxwire"; $K = "C:\Program Files\Kraxwire"
cd $W
$others = @(Get-CimInstance Win32_Process | ? { $_.ExecutablePath -like "C:\pipeline\*" -and $_.ExecutablePath -notlike "C:\pipeline\kraxwire\*" }) + @(Get-Process | ? { $_.ProcessName -match "krunk" })
if ($others.Count -gt 0) { "ABORT: other project running: $($others | % { $_.ProcessName })"; exit 9 }
$ver = if (Test-Path "$K\kraxwire-service.exe") { & "$K\kraxwire-service.exe" --version } else { "none" }
"installed before: $ver"
if ($ver -notmatch "1\.1\.0") {
  $p = Start-Process "$W\Kraxwire-1.1.0-setup.exe" -ArgumentList "/S" -Wait -PassThru
  "setup 1.1.0 /S exit $($p.ExitCode); now: $(& "$K\kraxwire-service.exe" --version)"
}
$ctl = "$K\kraxctl.exe"
$log = "$env:ProgramData\Kraxwire\logs\service.log"
$logStart = (Get-Item $log).Length
New-Item -ItemType File -Force "$W\fwtest.flag" | Out-Null
$wd = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File $W\fw-watchdog.ps1 -Seconds 300 -Dir `"$K`" -Flag $W\fwtest.flag" }
"watchdog pid $($wd.ProcessId)"
$a0 = @((& $ctl alerts | Out-String | ConvertFrom-Json).alerts).Count
$r = & $ctl mode ask | Out-String | ConvertFrom-Json
"mode ask: $($r.created.Count) known apps permitted automatically"
$t0 = Get-Date
1..3 | % { net view \\host.lan 2>&1 | Select-Object -First 1; Get-ChildItem \\host.lan\Data -ErrorAction SilentlyContinue | Select-Object -First 1 | Out-Null; Start-Sleep 3 }
Start-Sleep 3
$q = @((& $ctl ask | Out-String | ConvertFrom-Json).pending)
"queue: " + (($q | % { "#$($_.id) $($_.app) $($_.direction) $($_.remote) attempts=$($_.attempts)" }) -join "; ")
$al = @((& $ctl alerts | Out-String | ConvertFrom-Json).alerts)
"alerts: $a0 -> $($al.Count); A5 for system: $(@($al | ? { $_.kind -match 'ask' -and $_.app -eq 'system' }).Count)"
$fs = [IO.File]::Open($log, 'Open', 'Read', 'ReadWrite'); $fs.Seek($logStart, 0) | Out-Null
$new = (New-Object IO.StreamReader($fs)).ReadToEnd(); $fs.Close()
"service log 'ask to connect' lines:"; ($new -split "`n" | Select-String "ask to connect") | Select-Object -First 6 | % { "  $_" }
netsh wfp show netevents file="$W\netevents-110.xml" | Out-Null
[xml]$x = Get-Content "$W\netevents-110.xml"
$sys = @($x.netEvents.item | ? { $_.header.appId.asString -eq "System" -and $_.type -eq "FWPM_NET_EVENT_TYPE_CLASSIFY_DROP" })
"System classify-drop net events: $($sys.Count)"
if ($sys.Count -gt 0) {
  "System appId data (hex): $($sys[0].header.appId.data)"
  "System appId asString: '$($sys[0].header.appId.asString)'"
}
$s = @($q | ? { $_.app -eq "system" })
if ($s.Count -gt 0) { & $ctl ask $s[0].id allow remember | Out-Null; "answered System request #$($s[0].id): allow + remember" }
Start-Sleep 2
"rules for system: " + (@((& $ctl rules | Out-String | ConvertFrom-Json).rules | ? { $_.app -eq "system" }) | % { "$($_.app) in=$($_.inbound) out=$($_.outbound) origin=$($_.origin)" })
& $ctl mode click | Out-Null
"mode restored: $((& $ctl status | Out-String | ConvertFrom-Json).mode)"
Remove-Item "$W\fwtest.flag" -ErrorAction SilentlyContinue
Start-Sleep 2
"watchdog: " + (Get-Content "$K\fw-watchdog.log" -Tail 1)
