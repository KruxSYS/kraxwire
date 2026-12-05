$ErrorActionPreference = "Continue"
cd C:\pipeline\kraxwire
$others = Get-CimInstance Win32_Process | ? { $_.ExecutablePath -like "C:\pipeline\*" -and $_.ExecutablePath -notlike "C:\pipeline\kraxwire\*" }
$others += Get-Process | ? { $_.ProcessName -match "krunk" }
if ($others) { "ABORT: other project running"; $others | select ProcessId,ExecutablePath,ProcessName; exit 9 }
$curl = "C:\Windows\System32\curl.exe"
New-Item -ItemType File -Force fwtest.flag | Out-Null
$wd = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\pipeline\kraxwire\fw-watchdog.ps1 -Seconds 120 -Apps $curl" }
"watchdog pid $($wd.ProcessId)"
function Try-Curl($label) { $c = & $curl -s -o NUL -w "%{http_code}" --max-time 8 https://example.com 2>&1; "$label -> exit $LASTEXITCODE http $c" }
Try-Curl "baseline"
.\kraxctl.exe rule block $curl out | Select-String '"t"|app|outbound'
Try-Curl "blocked"
.\kraxctl.exe status | Select-String firewall
.\kraxctl.exe rule remove $curl | Out-Null
Try-Curl "unblocked"
Remove-Item fwtest.flag
Start-Sleep 1
Get-Content fw-watchdog.log -Tail 2
