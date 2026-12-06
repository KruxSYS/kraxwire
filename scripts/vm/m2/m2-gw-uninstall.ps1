# Phase 4: GlassWire's own uninstaller WITHOUT the firewall reset, then the idempotent revert.
. "$PSScriptRoot\m2-common.ps1"
if (Test-Path "$GwDir\uninstall.exe") {
  $p = Start-Process "$GwDir\uninstall.exe" -ArgumentList '/S','/nofirewallclean','/nostats' -PassThru
  if (-not $p.WaitForExit(300000)) { Stop-Process -Id $p.Id -Force; Log "uninstall.exe timed out, PID $($p.Id) killed" } else { Log "uninstall.exe exit $($p.ExitCode)" }
  # NSIS uninstallers copy themselves to %TEMP% and re-launch: wait for that copy too (by PID).
  Start-Sleep 5
  foreach ($c in Get-CimInstance Win32_Process | Where-Object { $_.Name -like 'Un_*.exe' -or $_.Name -eq 'Au_.exe' }) {
    $w = Get-Process -Id $c.ProcessId -ErrorAction SilentlyContinue; if ($w -and -not $w.WaitForExit(300000)) { Stop-Process -Id $c.ProcessId -Force; Log "NSIS child $($c.ProcessId) killed" } }
}
& "$PSScriptRoot\m2-revert.ps1"
& "$PSScriptRoot\m2-watchdog.ps1" -Disarm
& "$PSScriptRoot\m2-watchdog.ps1" -StepOnly -Disarm
