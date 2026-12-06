# Step a0: the 1.0.x updater script against a 1.1.0 server must fail cleanly (non-zero, no change).
param([string]$Site = 'http://127.0.0.1:18080')
$ps1 = 'C:\kraxwire-e2e\kraxwire-update.ps1'
$before = & 'C:\Program Files\Kraxwire\kraxwire-service.exe' --version
"before: $before"
$p = Start-Process powershell.exe -Wait -PassThru -NoNewWindow -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $ps1, '-SiteUrl', $Site) -RedirectStandardOutput C:\kraxwire-e2e\a0-out.txt -RedirectStandardError C:\kraxwire-e2e\a0-err.txt
"legacy kraxwire-update.ps1 exit code: $($p.ExitCode)"
"--- stdout"; Get-Content C:\kraxwire-e2e\a0-out.txt
"--- stderr"; Get-Content C:\kraxwire-e2e\a0-err.txt | Select-Object -First 6
$after = & 'C:\Program Files\Kraxwire\kraxwire-service.exe' --version
"after: $after; service $((Get-Service KraxwireSvc).Status)"
"unchanged: $($before -eq $after)"
