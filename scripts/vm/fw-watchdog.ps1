# Firewall test watchdog for the shared Windows VM.
#
# Started detached before every disruptive firewall test. After -Seconds it reverts the
# firewall unless the test removed the flag file first:
#   1. kraxctl mode click  + kraxctl rule remove <each test app>  (normal path)
#   2. if the service does not answer: stop it and run `kraxwire-service wfp-cleanup`
# It writes what it did to fw-watchdog.log next to this script.
#
#   powershell -File fw-watchdog.ps1 -Seconds 120 -Flag C:\pipeline\kraxwire\fwtest.flag
param(
    [int]$Seconds = 120,
    [string]$Flag = "C:\pipeline\kraxwire\fwtest.flag",
    [string]$Dir = "C:\pipeline\kraxwire",
    [string[]]$Apps = @()
)
$log = Join-Path $Dir "fw-watchdog.log"
function Log($m) { "$(Get-Date -Format o) [$PID] $m" | Add-Content $log }

Log "armed for $Seconds s (flag $Flag)"
# Monotonic: the VM's wall clock can jump by hours (time sync after resume), which would push
# a Get-Date deadline far out and leave the firewall in the test mode.
$sw = [Diagnostics.Stopwatch]::StartNew()
while ($sw.Elapsed.TotalSeconds -lt $Seconds) {
    if (-not (Test-Path $Flag)) { Log "flag removed: test finished, disarmed"; exit 0 }
    Start-Sleep -Milliseconds 500
}

Log "deadline reached: reverting"
$ctl = Join-Path $Dir "kraxctl.exe"
$svc = Join-Path $Dir "kraxwire-service.exe"
$ok = $true
$p = Start-Process $ctl -ArgumentList "mode","click" -NoNewWindow -PassThru -Wait -ErrorAction SilentlyContinue
if (-not $p -or $p.ExitCode -ne 0) { $ok = $false }
$p = Start-Process $ctl -ArgumentList "firewall","on" -NoNewWindow -PassThru -Wait -ErrorAction SilentlyContinue
foreach ($a in $Apps) {
    Start-Process $ctl -ArgumentList "rule","remove",$a -NoNewWindow -Wait -ErrorAction SilentlyContinue | Out-Null
}
if (-not $ok) {
    Log "service did not answer: stopping it and removing all Kraxwire WFP objects"
    Stop-Service KraxwireSvc -Force -ErrorAction SilentlyContinue
    & $svc wfp-cleanup 2>&1 | ForEach-Object { Log $_ }
}
Remove-Item $Flag -ErrorAction SilentlyContinue
Log "revert done (service answered: $ok)"
