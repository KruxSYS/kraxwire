# 1.1.1 VM proof, step C: finish step B after its SMB loop hung on a wall-clock jump (the VM
# clock went back ~8 h, so a Get-Date loop/deadline never ended). Re-arms a (monotonic) watchdog,
# stops the stuck step-B processes and the old watchdog by PID, then runs B's remaining checks.
param([string]$StuckPids = "")
$ErrorActionPreference = "Continue"
$W = "C:\pipeline\kraxwire"; $K = "C:\Program Files\Kraxwire"
cd $W
$ctl = "$K\kraxctl.exe"
$log = "$env:ProgramData\Kraxwire\logs\service.log"
function J($a) { & $ctl @a | Out-String | ConvertFrom-Json }
function A5Text { (& $ctl alerts --type ask --limit 1000 | Out-String) }
function A5 { @([regex]::Matches((A5Text), '(?m)^#\d+')) }
function A5System { $t = (A5Text) -replace '\s+', ' '; @([regex]::Matches($t, '(?i)\bsystem wants to connect')) }
# One SMB round = `net view` (exit 0) + a listing of \\host.lan\Data; counts what worked, so the
# Ask-mode result is recorded and not only the Block-all one.
$script:smbOk = 0; $script:smbFail = 0
function Smb($n) { 1..$n | % { net view \\host.lan 2>&1 | Out-Null; $nv = $LASTEXITCODE -eq 0; $ls = @(Get-ChildItem \\host.lan\Data -ErrorAction SilentlyContinue).Count -gt 0; if ($nv -and $ls) { $script:smbOk++ } else { $script:smbFail++ }; Start-Sleep 2 } }
function SmbReport($label) { "SMB $label`: $script:smbOk rounds OK, $script:smbFail failed"; $script:smbOk = 0; $script:smbFail = 0 }
# Service log lines since 1.1.1 started (the step-B upgrade).
function Since111 { $l = @(Get-Content $log); $i = ($l | Select-String "Kraxwire service 1.1.1 started" | Select-Object -Last 1).LineNumber; $l[($i - 1)..($l.Count - 1)] }

$new = (Get-ChildItem "$W\curl_new_*.exe" | Sort-Object LastWriteTime | Select-Object -Last 1).FullName
New-Item -ItemType File -Force "$W\fwtest2.flag" | Out-Null
$wd = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File $W\fw-watchdog.ps1 -Seconds 300 -Dir `"$K`" -Flag $W\fwtest2.flag -Apps $new" }
"new watchdog pid $($wd.ProcessId) (monotonic)"
foreach ($p in ($StuckPids -split "," | ? { $_ })) { Stop-Process -Id $p -Force -ErrorAction SilentlyContinue; "stopped pid $p" }
Remove-Item "$W\fwtest.flag" -ErrorAction SilentlyContinue
"mode now: $((J @('status')).mode)"
"Ask-mode SMB ran in step B from 05:51:18 UTC until stopped; 5 more rounds now"
Smb 5
SmbReport "in Ask to connect"
$q = @((J @('ask')).pending)
"queue: $($q.Count) [" + (($q | % { $_.app }) -join "; ") + "]; System entries: $(@($q | ? { $_.app -eq 'system' }).Count)"
$s = Since111
"service log since 1.1.1 start: $($s.Count) lines; 'ask to connect: system': $(@($s | Select-String 'ask to connect: system').Count); all 'ask to connect': $(@($s | Select-String 'ask to connect:').Count)"
"A5 alerts total: $((A5).Count); A5 'system wants to connect' (all time, the 1.1.0 baseline included): $((A5System).Count)"
"A5 lines after 1.1.1 start mentioning system: $(@($s | Select-String 'AskToConnect: system').Count)"
"--- positive control: $new"
1..3 | % { & $new -s -o NUL --max-time 6 https://example.com 2>&1 | Out-Null }
Start-Sleep 2
$c = @((J @('ask')).pending | ? { $_.app -like "*curl_new*" })
"control prompts: $($c.Count); attempts: $(($c | % { $_.attempts }) -join ',')"
if ($c.Count -gt 0) { & $ctl ask $c[0].id block remember | Out-Null; "answered block + remember" }
$r = J @('mode', 'blockall'); "--- mode blockall"
$n0 = @(Since111 | Select-String 'ask to connect: system').Count
"SMB in Block all: Test-Path \\host.lan\Data = $(Test-Path \\host.lan\Data)"
net view \\host.lan 2>&1 | Select-Object -First 3
Smb 5
SmbReport "in Block all"
"queue in Block all: $(@((J @('ask')).pending).Count); new 'ask to connect: system' lines: $(@(Since111 | Select-String 'ask to connect: system').Count - $n0)"
"--- restore"
& $ctl mode click | Out-Null
& $ctl rule remove $new | Out-Null
"mode: $((J @('status')).mode); rules: $(@((J @('rules')).rules).Count)"
Remove-Item "$W\fwtest2.flag" -ErrorAction SilentlyContinue
Start-Sleep 2
"watchdog: " + (Get-Content "$K\fw-watchdog.log" -Tail 1)
Remove-Item $new -ErrorAction SilentlyContinue
