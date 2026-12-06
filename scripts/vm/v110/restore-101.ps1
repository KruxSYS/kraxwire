# Put the VM back to the pre-test state for step a: Kraxwire 1.0.1 installed by its own install.ps1
# (no logon task, no Start-menu entry, no app started, as the VM had it), data kept.
# 1. remove whatever 1.1.0 build is installed (uninstall.exe /S, data kept), 2. download the
# published 1.0.1 setup.zip from the release server, check its SHA-256, run install.ps1.
# -WithGuiTask: let install.ps1 register the 'Kraxwire GUI' logon task (its default) and start the
# GUI through it in the console session, as a 1.0.1 user with autostart has it.
param([string]$Site = 'http://127.0.0.1:18080', [switch]$WithGuiTask)
$K = 'C:\Program Files\Kraxwire'
if (Test-Path "$K\uninstall.exe") {
  Copy-Item "$K\uninstall.exe" C:\kraxwire-e2e\uninstall-copy.exe -Force
  # _?= runs the uninstaller in place and waits (it then cannot delete itself; done below).
  $p = Start-Process C:\kraxwire-e2e\uninstall-copy.exe -ArgumentList '/S', "_?=$K" -Wait -PassThru
  "uninstall.exe /S exit: $($p.ExitCode)"
  Remove-Item C:\kraxwire-e2e\uninstall-copy.exe -Force
  "sc query: $(sc.exe query KraxwireSvc | Select-String 1060)"
  "data kept: $(Test-Path "$env:ProgramData\Kraxwire\kraxwire.db")"
  Remove-Item $K -Recurse -Force -ErrorAction SilentlyContinue
}
$rels = curl.exe -s "$Site/api/v1/releases" | ConvertFrom-Json
$r = $rels | Where-Object { $_.version -eq '1.0.1' -and $_.arch -eq 'x64-setup' }
$zip = 'C:\kraxwire-e2e\Kraxwire-1.0.1-setup.zip'
curl.exe -s -o $zip "$Site$($r.download_url)"
"1.0.1 zip sha256 ok: $((Get-FileHash $zip -Algorithm SHA256).Hash.ToLower() -eq $r.sha256)"
Remove-Item C:\kraxwire-e2e\v101 -Recurse -Force -ErrorAction SilentlyContinue
Expand-Archive $zip C:\kraxwire-e2e\v101
if ($WithGuiTask) {
  & powershell -NoProfile -ExecutionPolicy Bypass -File C:\kraxwire-e2e\v101\Kraxwire-1.0.1\install.ps1 -NoStartMenu -NoLaunch 2>&1 | Select-Object -Last 5
  "install.ps1 exit: $LASTEXITCODE"
  Start-ScheduledTask -TaskName 'Kraxwire GUI'
  Start-Sleep -Seconds 5
} else {
  & powershell -NoProfile -ExecutionPolicy Bypass -File C:\kraxwire-e2e\v101\Kraxwire-1.0.1\install.ps1 -NoAutostart -NoStartMenu -NoLaunch 2>&1 | Select-Object -Last 4
  "install.ps1 exit: $LASTEXITCODE"
}
