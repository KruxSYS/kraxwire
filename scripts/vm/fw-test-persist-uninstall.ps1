$ErrorActionPreference = "Continue"
cd C:\pipeline\kraxwire
$others = @(Get-CimInstance Win32_Process | ? { $_.ExecutablePath -like "C:\pipeline\*" -and $_.ExecutablePath -notlike "C:\pipeline\kraxwire\*" }) + @(Get-Process | ? { $_.ProcessName -match "krunk" })
if ($others.Count -gt 0) { "ABORT: other project running"; exit 9 }
$curl = "C:\Windows\System32\curl.exe"
New-Item -ItemType File -Force fwtest.flag | Out-Null
$wd = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\pipeline\kraxwire\fw-watchdog.ps1 -Seconds 150 -Apps $curl" }
"watchdog pid $($wd.ProcessId)"
function Try-Curl($label) { $c = & $curl -s -o NUL -w "%{http_code}" --max-time 8 https://example.com 2>&1; "$label -> exit $LASTEXITCODE http $c" }
function Fw { (.\kraxctl.exe status | Out-String | ConvertFrom-Json).firewall }
function WfpCount($tag) {
  netsh wfp show filters file="$PWD\f-$tag.xml" | Out-Null; netsh wfp show state file="$PWD\s-$tag.xml" | Out-Null
  $pat = "3f067226-eb38-445c-b77b-865aaa5347d7|4ee69159-2c21-4fab-b156-307ea01e02e0|Kraxwire"
  "$tag`: filters.xml matches $((Select-String -Path "f-$tag.xml" -Pattern $pat).Count), state.xml matches $((Select-String -Path "s-$tag.xml" -Pattern $pat).Count)"
}
.\kraxctl.exe rule block $curl out | Out-Null
Try-Curl "blocked"
Stop-Service KraxwireSvc -Force; "service: $((Get-Service KraxwireSvc).Status)"
Try-Curl "service stopped (persistent filter, fail-closed)"
Start-Service KraxwireSvc; Start-Sleep 3
Get-Content C:\ProgramData\Kraxwire\logs\service.log -Tail 6 | Select-String "reconciled"
Try-Curl "after restart"
.\kraxctl.exe firewall off | Out-Null; "firewall off: $(Fw)"
Try-Curl "firewall off"
.\kraxctl.exe firewall on | Out-Null; "firewall on: $(Fw)"
Try-Curl "firewall on again"
.\kraxctl.exe reset | Out-Null
"reset: $(@((.\kraxctl.exe rules | Out-String | ConvertFrom-Json).rules).Count) rules, $(Fw)"
Try-Curl "after reset"
Remove-Item fwtest.flag
WfpCount "installed"
.\kraxwire-service.exe uninstall
WfpCount "uninstalled"
.\kraxwire-service.exe install
.\kraxwire-service.exe start
"reinstalled: $(Fw)"
Start-Sleep 1
Get-Content fw-watchdog.log -Tail 2
