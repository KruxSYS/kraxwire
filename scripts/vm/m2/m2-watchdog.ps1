# Arm (or -Disarm) a SYSTEM one-shot task that runs m2-revert.ps1 after -Minutes, even if the
# SSH session is lost. -StepOnly: only undo a firewall mode change (policy import + stop GWCtlSrv).
param([int]$Minutes = 90, [switch]$StepOnly, [switch]$Disarm)
. "$PSScriptRoot\m2-common.ps1"
$name = if ($StepOnly) { 'KraxwireM2StepWatchdog' } else { 'KraxwireM2Watchdog' }
if ($Disarm) { Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue; Log "disarmed $name"; exit 0 }
$arg = "-NoProfile -ExecutionPolicy Bypass -File `"$PSScriptRoot\m2-revert.ps1`"" + $(if ($StepOnly) { ' -StepOnly' } else { '' })
$a = New-ScheduledTaskAction -Execute powershell.exe -Argument $arg
$t = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes($Minutes)
Register-ScheduledTask -TaskName $name -Action $a -Trigger $t -User SYSTEM -RunLevel Highest -Force | Out-Null
Log "armed $name for $((Get-Date).AddMinutes($Minutes).ToString('HH:mm:ss'))"
