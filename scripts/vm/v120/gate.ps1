$ErrorActionPreference = "Continue"
$k = "C:\Program Files\Kraxwire\kraxctl.exe"
$log = "C:\kraxwire-v120\gate.log"
function L($m) { Add-Content $log $m; }
Set-Content $log "gate test $(Get-Date -Format o)"
$others = @(Get-CimInstance Win32_Process | ? { $_.ExecutablePath -like "C:\pipeline\*" -and $_.ExecutablePath -notlike "C:\pipeline\kraxwire\*" }) + @(Get-Process | ? { $_.ProcessName -match "krunk" })
if ($others.Count -gt 0) { L "ABORT: other projects running"; exit 1 }
$orig = ((& $k rules) | ConvertFrom-Json).state.essentials
L "original essentials: $($orig -join ', ')"
$restore = ($orig | % { '"' + $_ + '"' }) -join ' '
# Watchdog (PID-based, Stopwatch): after 150 s start the service, gate off, essentials back.
$wdCmd = "`$sw=[Diagnostics.Stopwatch]::StartNew(); while(`$sw.Elapsed.TotalSeconds -lt 150){Start-Sleep 2}; Start-Service KraxwireSvc; Start-Sleep 5; & '$k' settings gate off; & '$k' essentials $restore; Add-Content $log 'WATCHDOG fired'"
$wd = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = "powershell.exe -NoProfile -Command `"$wdCmd`"" }
L "watchdog pid $($wd.ProcessId)"
function count($tag) {
  netsh wfp show filters file="C:\kraxwire-v120\g-$tag.xml" | Out-Null
  $x = Get-Content "C:\kraxwire-v120\g-$tag.xml" -Raw
  $items = [regex]::Matches($x, "(?s)<item>\s*<filterKey>.*?</item>\s*(?=<item>\s*<filterKey>|</filters>)") | % { $_.Value }
  $kx = @($items | ? { $_ -match "3f067226-eb38-445c-b77b-865aaa5347d7" })
  $gate = @($kx | ? { $_ -match "<name>Kraxwire Gate" })
  $boot = @($gate | ? { $_ -match "FWPM_FILTER_FLAG_BOOTTIME" })
  L "$tag`: kraxwire filters $($kx.Count); gate filters $($gate.Count) (boot-time $($boot.Count), persistent $($gate.Count - $boot.Count)); GateBlock persistent $(@($gate | ? { $_ -match 'Kraxwire GateBlock' -and $_ -notmatch 'BOOTTIME' }).Count)"
}
function curlt($tag) { $o = & C:\kraxwire-v120\curl_v120.exe -s -o NUL -w "%{http_code}" --max-time 6 http://1.1.1.1/ 2>&1; L "$tag curl_v120 -> 1.1.1.1:80: code=$o exit=$LASTEXITCODE" }
& $k essentials @($orig + "C:\Windows\System32\OpenSSH\sshd.exe") | Out-Null
L "essentials + sshd.exe (keeps the SSH session through the gate)"
count "before"
& $k settings gate on | Out-Null
Start-Sleep 2
count "gate-on (service running)"
curlt "gate-on (service running)"
$t0 = Get-Date
Stop-Service KraxwireSvc -Force
L "service: $((Get-Service KraxwireSvc).Status)"
count "service-stopped"
curlt "service-stopped"
$crash = @(Get-WinEvent -LogName Application -MaxEvents 10 -ErrorAction SilentlyContinue | ? { $_.TimeCreated -ge $t0 -and $_.ProviderName -eq "Application Error" -and $_.Message -match "kraxwire-service" })
L "kraxwire-service crash events at stop: $($crash.Count)"
Start-Service KraxwireSvc
Start-Sleep 6
L "service: $((Get-Service KraxwireSvc).Status)"
count "service-started (ready)"
curlt "service-started"
& $k settings gate off | Out-Null
Start-Sleep 2
count "gate-off"
& $k essentials @orig | Out-Null
L "essentials restored: $((((& $k rules) | ConvertFrom-Json).state.essentials) -join ', ')"
Get-CimInstance Win32_Process -Filter "ProcessId=$($wd.ProcessId)" | % { Invoke-CimMethod -InputObject $_ -MethodName Terminate | Out-Null; L "watchdog $($wd.ProcessId) stopped" }
Get-Content C:\ProgramData\Kraxwire\logs\service.log -Tail 14 | % { L "  log: $_" }
L "DONE"
