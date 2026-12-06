# Step d: uninstall.exe /S [/PURGE]. An NSIS uninstaller copies itself to %TEMP% (Au_.exe) and the
# original returns at once: wait for that copy to finish, then check WFP (provider, sublayer,
# filters), the service, both tasks, the shortcut, the Apps & features entry, the folder and the data.
param([switch]$Purge)
$K = 'C:\Program Files\Kraxwire'
$args_ = @('/S'); if ($Purge) { $args_ += '/PURGE' }
"running $K\uninstall.exe $($args_ -join ' ')"
$p = Start-Process "$K\uninstall.exe" -ArgumentList $args_ -Wait -PassThru
"uninstall.exe (launcher) exit: $($p.ExitCode)"
Start-Sleep -Seconds 1
for ($i = 0; $i -lt 120; $i++) {
  $au = Get-Process | Where-Object { $_.ProcessName -like 'Au_*' }
  if (-not $au) { break }
  Start-Sleep -Seconds 1
}
"waited for the %TEMP% uninstaller (Au_.exe): $i s"
$tmp = 'C:\kraxwire-e2e\wfp'; New-Item -ItemType Directory -Force $tmp | Out-Null
netsh wfp show filters file="$tmp\filters.xml" | Out-Null
netsh wfp show state file="$tmp\state.xml" | Out-Null
$pat = '3f067226-eb38-445c-b77b-865aaa5347d7|4ee69159-2c21-4fab-b156-307ea01e02e0|Kraxwire'
"WFP matches (Kraxwire provider/sublayer GUIDs or name) in netsh wfp show filters + state: $(@(Select-String -Path "$tmp\filters.xml", "$tmp\state.xml" -Pattern $pat).Count)"
"sc query KraxwireSvc: $((sc.exe query KraxwireSvc | Out-String).Trim() -replace '\s+', ' ')"
foreach ($t in 'Kraxwire GUI', 'Kraxwire update') { "task '$t': $(if (Get-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue) { 'present' } else { 'gone' })" }
"start menu shortcut: $(if (Test-Path "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Kraxwire.lnk") { 'present' } else { 'gone' })"
"apps & features entry: $(if (Test-Path 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\Kraxwire') { 'present' } else { 'gone' })"
"install folder: $(if (Test-Path $K) { 'present: ' + ((Get-ChildItem $K | ForEach-Object Name) -join ', ') } else { 'gone' })"
"data folder %ProgramData%\Kraxwire: $(if (Test-Path "$env:ProgramData\Kraxwire") { 'kept: ' + ((Get-ChildItem "$env:ProgramData\Kraxwire" | ForEach-Object Name) -join ', ') } else { 'gone' })"
"gui processes: $(@(Get-Process kraxwire -ErrorAction SilentlyContinue).Count)"
Remove-Item $tmp -Recurse -Force
