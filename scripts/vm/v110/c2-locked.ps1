# Step c, case 2: a file of the installation is held open by another program with no sharing (it
# can be neither written nor renamed aside). The setup run by the updater must refuse with exit 3
# and nothing changed; the updater reports exit 4 (setup failed, version unchanged). The old
# service and the GUI are started again.
$K = 'C:\Program Files\Kraxwire'
$log = "$env:ProgramData\Kraxwire\logs\update.log"
"before: $(& "$K\kraxwire-service.exe" --version); rules $(((& "$K\kraxctl.exe" rules | Out-String | ConvertFrom-Json).rules).Count)"
$locker = Start-Process powershell.exe -PassThru -WindowStyle Hidden -ArgumentList '-NoProfile', '-Command', "`$f = [System.IO.File]::Open('$K\README.md', 'Open', 'Read', 'None'); Start-Sleep -Seconds 240; `$f.Close()"
Start-Sleep -Seconds 3
"locker pid $($locker.Id) holds $K\README.md (FileShare None)"
$n0 = (Get-Content $log).Count
& "$K\kraxwire-update.exe"
"kraxwire-update.exe exit code: $LASTEXITCODE (expected 4)"
Stop-Process -Id $locker.Id -Force
"locker $($locker.Id) stopped"
Start-Sleep -Seconds 3
"after: $(& "$K\kraxwire-service.exe" --version); service $((Get-Service KraxwireSvc).Status); rules $(((& "$K\kraxctl.exe" rules | Out-String | ConvertFrom-Json).rules).Count)"
"running service_version (IPC): $((& "$K\kraxctl.exe" status | Out-String | ConvertFrom-Json).service_version)"
"install folder: $((Get-ChildItem $K | ForEach-Object Name) -join ', ')"
"updates folder: $((Get-ChildItem "$env:ProgramData\Kraxwire\updates" | ForEach-Object Name) -join ', ')"
Get-CimInstance Win32_Process -Filter "Name='kraxwire.exe'" | ForEach-Object { "gui pid $($_.ProcessId) session $($_.SessionId)" }
"--- update.log (this run)"
Get-Content $log | Select-Object -Skip $n0
"--- setup.log"
Get-Content "$env:ProgramData\Kraxwire\logs\setup.log" | Where-Object { $_ -notmatch '^\s*$' } | Select-Object -Last 14
