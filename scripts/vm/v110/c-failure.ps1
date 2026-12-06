# Step c: the release server's manifest has a wrong SHA-256 for the setup (staging only). The updater
# must refuse the download (exit 3), leave the installed version untouched and clean its folder.
$K = 'C:\Program Files\Kraxwire'
"before: $(& "$K\kraxwire-service.exe" --version)"
$log = "$env:ProgramData\Kraxwire\logs\update.log"
$n0 = if (Test-Path $log) { (Get-Content $log).Count } else { 0 }
& "$K\kraxwire-update.exe"
"kraxwire-update.exe exit code: $LASTEXITCODE (expected 3)"
"after: $(& "$K\kraxwire-service.exe" --version); service $((Get-Service KraxwireSvc).Status)"
"updates folder: $((Get-ChildItem "$env:ProgramData\Kraxwire\updates" | ForEach-Object Name) -join ', ')"
"--- update.log (this run)"
Get-Content $log | Select-Object -Skip $n0
