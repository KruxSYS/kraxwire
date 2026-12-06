# Phase 0: abort if another workload runs; baseline, firewall export, restore point, clock sync.
. "$PSScriptRoot\m2-common.ps1"
$others = Test-OtherWorkload
if ($others.Count) { Log "ABORT: other project running: $($others.ExecutablePath -join ', ')"; exit 9 }
$due = foreach ($t in Get-ScheduledTask | Where-Object { $_.TaskPath -eq '\' -and $_.State -ne 'Disabled' -and $_.TaskName -notmatch '^(MicrosoftEdgeUpdate|OneDrive)' }) {
  $i = Get-ScheduledTaskInfo -TaskName $t.TaskName
  if ($t.State -eq 'Running' -or ($i.NextRunTime -and $i.NextRunTime -lt (Get-Date).AddHours(3))) { $t.TaskName } }
if ($due) { Log "ABORT: tasks running or due within 3 h: $($due -join ', ')"; exit 9 }
& "$PSScriptRoot\baseline.ps1" -Out "$M2\baseline_pre2"
netsh advfirewall export "$M2\advfirewall-pre.wfw" | Out-Null
Log "firewall policy exported: $(Test-Path "$M2\advfirewall-pre.wfw")"
foreach ($k in 'HKLM\SOFTWARE\GlassWire','HKLM\SOFTWARE\WOW6432Node\GlassWire') { "$k present: $(Test-Path ('Registry::' + $k))" | Tee-Object -Append "$M2\preflight.txt" }
$sr = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore'
Set-ItemProperty $sr -Name SystemRestorePointCreationFrequency -Value 0 -Type DWord
Checkpoint-Computer -Description 'pre-GlassWire M2' -RestorePointType MODIFY_SETTINGS
$rp = Get-ComputerRestorePoint | Where-Object Description -eq 'pre-GlassWire M2' | Select-Object -Last 1
"$($rp.SequenceNumber) $($rp.CreationTime)" | Out-File "$M2\restore-point.txt"
Log "restore point: $($rp.SequenceNumber)"
Start-Service w32time -ErrorAction SilentlyContinue; w32tm /resync /force | Out-Null
Log "preflight done; UTC $([DateTime]::UtcNow.ToString('o'))"
