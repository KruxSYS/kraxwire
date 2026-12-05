$ErrorActionPreference = "Continue"
cd C:\pipeline\kraxwire
$others = @(Get-CimInstance Win32_Process | ? { $_.ExecutablePath -like "C:\pipeline\*" -and $_.ExecutablePath -notlike "C:\pipeline\kraxwire\*" }) + @(Get-Process | ? { $_.ProcessName -match "krunk" })
if ($others.Count -gt 0) { "ABORT: other project running"; exit 9 }
function Rules { $j = .\kraxctl.exe rules | Out-String | ConvertFrom-Json; $j }
function RuleText($j) { ($j.rules | sort app | % { "$($_.app)|$($_.inbound)|$($_.outbound)|$($_.origin)|$($_.expires)" }) -join "`n" }
$before = Rules
$ess = @($before.state.essentials)
"essentials before: $($ess -join ', ')"
$withSshd = $ess + @("C:\Windows\System32\OpenSSH\sshd.exe")
.\kraxctl.exe essentials @withSshd | Out-Null
$rulesBefore = RuleText (Rules)
"rules before: $(@((Rules).rules).Count)"
.\kraxctl.exe status | Select-String '"firewall"'

# loopback listener (powershell.exe is not essential, so only the loopback permit lets it accept)
$job = Start-Job { $l = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 18081); $l.Start(); for ($i=0; $i -lt 3; $i++) { $c = $l.AcceptTcpClient(); $s = $c.GetStream(); $b = [byte[]]::new(1024); [void]$s.Read($b,0,1024); $r = [Text.Encoding]::ASCII.GetBytes("HTTP/1.0 200 OK`r`nContent-Length: 2`r`n`r`nok"); $s.Write($r,0,$r.Length); $c.Close() }; $l.Stop() }
Start-Sleep 2

New-Item -ItemType File -Force fwtest.flag | Out-Null
$wd = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\pipeline\kraxwire\fw-watchdog.ps1 -Seconds 120" }
"watchdog pid $($wd.ProcessId)"
function Try-Curl($label, $url) { $c = & curl.exe -s -o NUL -w "%{http_code}" --max-time 8 $url 2>&1; "$label -> exit $LASTEXITCODE http $c" }
Try-Curl "click mode external" https://example.com
Try-Curl "click mode loopback" http://127.0.0.1:18081/
.\kraxctl.exe mode blockall | Out-Null
"$(Get-Date -Format HH:mm:ss) entered Block all"
.\kraxctl.exe status | Select-String '"mode"|"firewall"'
Try-Curl "block all external" https://example.com
Try-Curl "block all loopback" http://127.0.0.1:18081/
$d = Resolve-DnsName example.com -Type A -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue | select -First 1
"block all DNS via svchost (essential): $(if ($d) { $d.IPAddress } else { 'failed' })"
Start-Sleep 40
"$(Get-Date -Format HH:mm:ss) leaving Block all"
.\kraxctl.exe mode click | Out-Null
Try-Curl "click mode external again" https://example.com
Try-Curl "click mode loopback again" http://127.0.0.1:18081/
.\kraxctl.exe essentials @ess | Out-Null
$after = Rules
$rulesAfter = RuleText $after
"rules after: $(@($after.rules).Count); identical: $($rulesAfter -eq $rulesBefore)"
"essentials after: $($after.state.essentials -join ', ')"
.\kraxctl.exe status | Select-String '"mode"|"firewall"'
Remove-Item fwtest.flag
Stop-Job $job -ErrorAction SilentlyContinue; Remove-Job $job -Force -ErrorAction SilentlyContinue
Start-Sleep 1
Get-Content fw-watchdog.log -Tail 2
