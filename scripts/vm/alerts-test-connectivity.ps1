# M8 A4 check: disable the VM's adapter for 20 s from a SYSTEM scheduled task, with a second
# task as watchdog that re-enables it after 120 s whatever happens. SSH drops while the adapter
# is off, so this script only arms the tasks and returns; the caller reconnects and reads the
# alerts afterwards (alerts-test-connectivity-check.ps1).
param([string]$Adapter = "Ethernet")
$ErrorActionPreference = "Stop"
$others = @(Get-CimInstance Win32_Process | ? { ($_.ExecutablePath -like "C:\pipeline\*" -and $_.ExecutablePath -notlike "C:\pipeline\kraxwire\*") -or $_.Name -match "krunk" })
if ($others.Count -gt 0) { "ABORT: other project running: $($others.ExecutablePath -join ', ')"; exit 9 }
$user = "NT AUTHORITY\SYSTEM"
$on = "Enable-NetAdapter -Name '$Adapter' -Confirm:`$false"
$wdAction = New-ScheduledTaskAction -Execute powershell.exe -Argument "-NoProfile -Command `"$on`""
$wdTrigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddSeconds(120)
Register-ScheduledTask -TaskName KraxwireM8Watchdog -Action $wdAction -Trigger $wdTrigger -User $user -RunLevel Highest -Force | Out-Null
$cycle = "Add-Content C:\pipeline\kraxwire\m8-adapter.log ((Get-Date -Format o) + ' off'); Disable-NetAdapter -Name '$Adapter' -Confirm:`$false; Start-Sleep 20; $on; Add-Content C:\pipeline\kraxwire\m8-adapter.log ((Get-Date -Format o) + ' on')"
$action = New-ScheduledTaskAction -Execute powershell.exe -Argument "-NoProfile -Command `"$cycle`""
Register-ScheduledTask -TaskName KraxwireM8AdapterCycle -Action $action -User $user -RunLevel Highest -Force | Out-Null
"armed: watchdog re-enables '$Adapter' at $((Get-Date).AddSeconds(120).ToString('HH:mm:ss')); cycle starts in 3 s"
Start-Sleep 1
Start-ScheduledTask -TaskName KraxwireM8AdapterCycle
"started"
