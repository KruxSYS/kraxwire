# M8 A5 check: one alert per deduplicated Ask prompt (three dropped runs → one prompt, one alert).
# Ask mode is VM-wide, so it runs under fw-watchdog.ps1 and only when no other project runs.
$ErrorActionPreference = "Continue"
cd C:\pipeline\kraxwire
$others = @(Get-CimInstance Win32_Process | ? { ($_.ExecutablePath -like "C:\pipeline\*" -and $_.ExecutablePath -notlike "C:\pipeline\kraxwire\*") -or $_.Name -match "krunk" })
if ($others.Count -gt 0) { "ABORT: other project running"; exit 9 }
$out = "C:\pipeline\kraxwire\m8-evidence-ask.txt"
Remove-Item $out -ErrorAction SilentlyContinue
function Log($m) { $m | Tee-Object -FilePath $out -Append }
$new = "C:\pipeline\kraxwire\a5test_$(Get-Date -Format HHmmss).exe"
Copy-Item C:\Windows\System32\curl.exe $new
New-Item -ItemType File -Force fwtest.flag | Out-Null
$wd = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\pipeline\kraxwire\fw-watchdog.ps1 -Seconds 120 -Apps $new" }
Log "=== A5 ask alert, $(Get-Date -Format o), app $new, watchdog pid $($wd.ProcessId)"
.\kraxctl.exe mode ask | Out-Null
for ($i = 1; $i -le 3; $i++) { & $new -s -o NUL --max-time 5 https://example.com; Log "run $i -> exit $LASTEXITCODE"; Start-Sleep 1 }
Start-Sleep 2
$q = (.\kraxctl.exe ask | Out-String | ConvertFrom-Json).pending
Log ("ask queue: " + (($q | % { "#$($_.id) $($_.app) attempts=$($_.attempts)" }) -join "; "))
Log ((.\kraxctl.exe alerts --type ask --limit 3 | Out-String).TrimEnd())
.\kraxctl.exe mode click | Out-Null
.\kraxctl.exe rule remove $new 2>$null | Out-Null
Remove-Item fwtest.flag
Start-Sleep 1
Remove-Item $new -ErrorAction SilentlyContinue
Log ((Get-Content fw-watchdog.log -Tail 1) -join "")
