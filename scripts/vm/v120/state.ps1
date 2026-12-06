$others = @(Get-CimInstance Win32_Process | ? { $_.ExecutablePath -like "C:\pipeline\*" -and $_.ExecutablePath -notlike "C:\pipeline\kraxwire\*" }) + @(Get-Process | ? { $_.ProcessName -match "krunk" })
"other projects running: $($others.Count)"; $others | % { "  $($_.ProcessId) $($_.ExecutablePath)" }
$svc = Get-CimInstance Win32_Service -Filter "Name='KraxwireSvc'"
"service: $($svc.State) $($svc.PathName)"
$dir = Split-Path ($svc.PathName.Trim('"') -replace '" .*','') 
& "$dir\kraxwire-service.exe" version
& "$dir\kraxctl.exe" status 2>&1 | Select-Object -First 12
& "$dir\kraxctl.exe" rules 2>&1 | Select-Object -First 6
Get-Content C:\ProgramData\Kraxwire\updates\updater.json -ErrorAction SilentlyContinue
Get-ScheduledTask -TaskName "Kraxwire GUI" -ErrorAction SilentlyContinue | % { "task: $($_.TaskName) runlevel=$($_.Principal.RunLevel) $($_.Actions.Execute) $($_.Actions.Arguments)" }
(Get-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System).EnableLUA
