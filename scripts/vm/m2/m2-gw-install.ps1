# Phase 2: install GlassWire by hand (the input is an installed folder, not a setup.exe).
# The driver is switched to demand start BEFORE its first start, so no reboot ever loads it.
. "$PSScriptRoot\m2-common.ps1"
if ((Test-OtherWorkload).Count) { Log 'ABORT: other project running'; exit 9 }
& "$PSScriptRoot\m2-watchdog.ps1" -Minutes 90
New-Item -ItemType Directory -Force $GwDir | Out-Null
Copy-Item "$GwSrc\*" $GwDir -Recurse -Force; Log "copied to $GwDir"
$inf = "$GwDir\driver\x64\gwdrv.inf"
$p = Start-Process rundll32.exe -ArgumentList "setupapi.dll,InstallHinfSection DefaultInstall.NTamd64 132 $inf" -PassThru -Wait
Log "INF DefaultInstall exit $($p.ExitCode)"
sc.exe config gwdrv start= demand | Out-Null
sc.exe qc gwdrv | Out-File "$M2\sc-qc-gwdrv.txt"
if ((Get-Content "$M2\sc-qc-gwdrv.txt" -Raw) -notmatch 'DEMAND_START') { Log 'ABORT: gwdrv is not demand-start'; & "$PSScriptRoot\m2-revert.ps1"; exit 2 }
sc.exe start gwdrv | Out-File "$M2\sc-start-gwdrv.txt"; Log "gwdrv: $((sc.exe query gwdrv) -match 'STATE')"
# Service: the install switch of GWCtlSrv.exe is unknown; probe for usage text first (15 s, PID only).
$probe = Start-Process "$GwDir\GWCtlSrv.exe" -ArgumentList '-h' -PassThru -RedirectStandardOutput "$M2\gwctlsrv-h.txt" -RedirectStandardError "$M2\gwctlsrv-h.err" -WindowStyle Hidden
if (-not $probe.WaitForExit(15000)) { Stop-Process -Id $probe.Id -Force; Log "GWCtlSrv -h still running after 15 s, PID $($probe.Id) killed" }
Log "GWCtlSrv -h output: $((Get-Content "$M2\gwctlsrv-h.txt","$M2\gwctlsrv-h.err" -ErrorAction SilentlyContinue) -join ' | ')"
if (-not (Get-Service GWCtlSrv -ErrorAction SilentlyContinue)) {
  sc.exe create GWCtlSrv binPath= "`"$GwDir\GWCtlSrv.exe`"" start= demand obj= LocalSystem DisplayName= "GlassWire Control Service" | Out-Null
}
sc.exe qc GWCtlSrv | Out-File "$M2\sc-qc-gwctlsrv.txt"
sc.exe start GWCtlSrv | Out-Null
$deadline = (Get-Date).AddMinutes(2)
while ((Get-Service GWCtlSrv).Status -ne 'Running' -and (Get-Date) -lt $deadline) { Start-Sleep 2 }
Log "GWCtlSrv: $((Get-Service GWCtlSrv).Status)"
if ((Get-Service GWCtlSrv).Status -ne 'Running') { Log 'ABORT: service did not start in 2 min'; exit 3 }
Start-Sleep 10
Get-NetTCPConnection -State Listen | Where-Object { (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).Path -like "$GwDir\*" } |
  Select-Object LocalAddress,LocalPort,OwningProcess | Format-Table | Out-String | Out-File "$M2\gw-listen.txt"
[IO.Directory]::GetFiles('\\.\pipe\') | Where-Object { $_ -match 'glass|gw' } | Out-File "$M2\gw-pipes.txt"
reg export 'HKLM\SOFTWARE\WOW6432Node\GlassWire' "$M2\gw-registry.reg" /y 2>&1 | Out-Null
Log 'install done; start the GUI on the desktop: win gui "C:\Program Files (x86)\GlassWire\GlassWire.exe"'
