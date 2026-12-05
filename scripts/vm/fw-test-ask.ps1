$ErrorActionPreference = "Continue"
cd C:\pipeline\kraxwire
$others = @(Get-CimInstance Win32_Process | ? { $_.ExecutablePath -like "C:\pipeline\*" -and $_.ExecutablePath -notlike "C:\pipeline\kraxwire\*" }) + @(Get-Process | ? { $_.ProcessName -match "krunk" })
if ($others.Count -gt 0) { "ABORT: other project running"; exit 9 }
$new = "C:\pipeline\kraxwire\curl_new_$(Get-Date -Format HHmmss).exe"; "test app: $new"
Copy-Item C:\Windows\System32\curl.exe $new -Force
New-Item -ItemType File -Force fwtest.flag | Out-Null
$wd = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\pipeline\kraxwire\fw-watchdog.ps1 -Seconds 240 -Apps $new" }
"watchdog pid $($wd.ProcessId)"
$ev = Start-Process .\kraxctl.exe -ArgumentList "events","--seconds","230" -RedirectStandardOutput events.txt -NoNewWindow -PassThru
function Try-Curl($label) { $c = & $new -s -o NUL -w "%{http_code}" --max-time 8 https://example.com 2>&1; "$label -> exit $LASTEXITCODE http $c" }
function Queue { (.\kraxctl.exe ask | Out-String | ConvertFrom-Json).pending }
Try-Curl "click mode, unknown app"
$r = .\kraxctl.exe mode ask | Out-String | ConvertFrom-Json
"mode ask: $($r.created.Count) known apps permitted automatically"
.\kraxctl.exe status | Select-String '"mode"|"firewall"'
Try-Curl "ask mode, first attempt"
Start-Sleep 2
$q = @(Queue); "queue: " + ($q | % { "#$($_.id) $($_.app) $($_.direction) $($_.remote) attempts=$($_.attempts)" })
if ($q.Count -gt 0) {
  .\kraxctl.exe ask $q[0].id allow | Out-Null; "answered allow (this time)"
  Try-Curl "after Allow"
  Start-Sleep 70
  "temporary rule after exit + grace: " + (@((.\kraxctl.exe rules | Out-String | ConvertFrom-Json).rules | ? { $_.app -like "*curl_new*" }).Count)
  Try-Curl "next run (temporary answer ended with the process)"
  Start-Sleep 2
  $q = @(Queue); "queue: " + ($q | % { "#$($_.id) $($_.app) $($_.direction) attempts=$($_.attempts)" })
  if ($q.Count -gt 0) { .\kraxctl.exe ask $q[0].id block remember | Out-Null; "answered block + remember" }
  Try-Curl "after Block"
  Try-Curl "after Block again"
  Start-Sleep 2
  "queue after block: $(@(Queue).Count) pending"
}
(.\kraxctl.exe rules | Out-String | ConvertFrom-Json).rules | ? { $_.app -like "*curl_new*" } | % { "rule: $($_.app) in=$($_.inbound) out=$($_.outbound) origin=$($_.origin) expires=$($_.expires)" }
.\kraxctl.exe mode click | Out-Null
.\kraxctl.exe rule remove $new | Out-Null
Try-Curl "click mode, rule removed"
Remove-Item fwtest.flag
Start-Sleep 1; Remove-Item $new -ErrorAction SilentlyContinue
Start-Sleep 1
Invoke-CimMethod -InputObject (Get-CimInstance Win32_Process -Filter "ProcessId=$($ev.Id)") -MethodName Terminate | Out-Null
"--- events"
Get-Content events.txt | % { if ($_.Length -gt 220) { $_.Substring(0,220) + "..." } else { $_ } } | Select-String -NotMatch AppSeen
"--- watchdog"
Get-Content fw-watchdog.log -Tail 2
