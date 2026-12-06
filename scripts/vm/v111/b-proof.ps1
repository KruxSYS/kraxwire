# 1.1.1 VM proof, step B: upgrade 1.1.0 -> 1.1.1 through kraxwire-update.exe from the staging
# site (reverse tunnel on 127.0.0.1:18080), then check in Ask to connect (~2 min of SMB) and
# Block all that System never prompts, that its permit is in WFP, that the stale `system` rule
# from step A is gone, and that a new app still prompts exactly once (positive control).
# A watchdog (fw-watchdog.ps1, killed by PID only) reverts to Click to block if this stops early.
$ErrorActionPreference = "Continue"
$W = "C:\pipeline\kraxwire"; $K = "C:\Program Files\Kraxwire"
cd $W
$others = @(Get-CimInstance Win32_Process | ? { $_.ExecutablePath -like "C:\pipeline\*" -and $_.ExecutablePath -notlike "C:\pipeline\kraxwire\*" }) + @(Get-Process | ? { $_.ProcessName -match "krunk" })
if ($others.Count -gt 0) { "ABORT: other project running"; exit 9 }
$ctl = "$K\kraxctl.exe"
$log = "$env:ProgramData\Kraxwire\logs\service.log"
function LogSince($pos) { $fs = [IO.File]::Open($log, 'Open', 'Read', 'ReadWrite'); $fs.Seek($pos, 0) | Out-Null; $t = (New-Object IO.StreamReader($fs)).ReadToEnd(); $fs.Close(); $t -split "`n" }
function J($a) { & $ctl @a | Out-String | ConvertFrom-Json }
# `kraxctl alerts` prints text: one "#<id> ..." line per alert (the message may wrap).
function A5Text { (& $ctl alerts --type ask --limit 1000 | Out-String) }
function A5 { @([regex]::Matches((A5Text), '(?m)^#\d+')) }
function A5System { $t = (A5Text) -replace '\s+', ' '; @([regex]::Matches($t, '(?i)\bsystem wants to connect')) }
# One SMB round = `net view` (exit 0) + a listing of \\host.lan\Data; counts what worked, so the
# Ask-mode result is recorded and not only the Block-all one.
$script:smbOk = 0; $script:smbFail = 0
function Smb($n) { 1..$n | % { net view \\host.lan 2>&1 | Out-Null; $nv = $LASTEXITCODE -eq 0; $ls = @(Get-ChildItem \\host.lan\Data -ErrorAction SilentlyContinue).Count -gt 0; if ($nv -and $ls) { $script:smbOk++ } else { $script:smbFail++ }; Start-Sleep 2 } }
function SmbReport($label) { "SMB $label`: $script:smbOk rounds OK, $script:smbFail failed"; $script:smbOk = 0; $script:smbFail = 0 }

"--- before: $(& "$K\kraxwire-service.exe" --version); system rules: $(@((J @('rules')).rules | ? { $_.app -eq 'system' }).Count)"
$pos0 = (Get-Item $log).Length
& "$K\kraxwire-update.exe" --site http://127.0.0.1:18080 --force 2>&1 | Select-Object -Last 4
"update exit $LASTEXITCODE"
Start-Sleep 5
"--- after: $(& "$K\kraxwire-service.exe" --version); running: $((J @('status')).service_version)"
"system rules now: $(@((J @('rules')).rules | ? { $_.app -eq 'system' }).Count)"
"stale-rule log lines:"; LogSince $pos0 | Select-String "stale rule for system" | % { "  $_" }

$new = "$W\curl_new_$(Get-Date -Format HHmmss).exe"; Copy-Item C:\Windows\System32\curl.exe $new -Force
New-Item -ItemType File -Force "$W\fwtest.flag" | Out-Null
$wd = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File $W\fw-watchdog.ps1 -Seconds 420 -Dir `"$K`" -Flag $W\fwtest.flag -Apps $new" }
"watchdog pid $($wd.ProcessId)"
$a5Before = (A5).Count; $a5SysBefore = (A5System).Count
$pos = (Get-Item $log).Length
$r = J @('mode', 'ask'); "--- mode ask: $($r.created.Count) known apps permitted automatically"
netsh wfp show filters file="$W\filters-111.xml" | Out-Null
[xml]$fx = Get-Content "$W\filters-111.xml"
$sysf = @($fx.wfpdiag.filters.item + $fx.filters.item | ? { $_ -and $_.displayData.name -like "Kraxwire EssentialPermit" -and ($_.filterCondition.item | ? { $_.fieldKey -eq "FWPM_CONDITION_ALE_APP_ID" -and $_.conditionValue.byteBlob.data -eq "530079007300740065006d000000" }) })
"WFP Kraxwire EssentialPermit filters with ALE_APP_ID = System: $($sysf.Count) (layers: $(($sysf | % { $_.layerKey }) -join ', '))"
"SMB loop ~2 min..."; $sw = [Diagnostics.Stopwatch]::StartNew()   # monotonic (the VM clock can jump)
while ($sw.Elapsed.TotalSeconds -lt 120) { Smb 1 }
SmbReport "in Ask to connect"
$q = @((J @('ask')).pending)
"queue after SMB: $($q.Count); System entries: $(@($q | ? { $_.app -eq 'system' }).Count)"
"A5 alerts: $a5Before -> $((A5).Count); A5 for system (all time, incl. 1.1.0 baseline): $((A5System).Count)"
$askLines = @(LogSince $pos | Select-String "ask to connect: system")
"A5 for system new in this run: $((A5System).Count - $a5SysBefore)"
"service log 'ask to connect: system' lines: $($askLines.Count)"
"--- positive control: $new"
1..3 | % { & $new -s -o NUL --max-time 6 https://example.com 2>&1 | Out-Null }
Start-Sleep 2
$c = @((J @('ask')).pending | ? { $_.app -like "*curl_new*" })
"control prompts: $($c.Count); attempts: $(($c | % { $_.attempts }) -join ',')"
if ($c.Count -gt 0) { & $ctl ask $c[0].id block remember | Out-Null; "answered block + remember" }
$r = J @('mode', 'blockall'); "--- mode blockall"
$pos2 = (Get-Item $log).Length
$ok = Test-Path \\host.lan\Data; net view \\host.lan 2>&1 | Select-Object -First 1
"SMB in Block all: Test-Path \\host.lan\Data = $ok"
Smb 5
SmbReport "in Block all"
"queue in Block all: $(@((J @('ask')).pending).Count); 'ask to connect: system' lines: $(@(LogSince $pos2 | Select-String 'ask to connect: system').Count)"
"--- restore"
& $ctl mode click | Out-Null
& $ctl rule remove $new | Out-Null
"mode: $((J @('status')).mode); rules: $(@((J @('rules')).rules).Count)"
Remove-Item "$W\fwtest.flag" -ErrorAction SilentlyContinue
Start-Sleep 2
"watchdog: " + (Get-Content "$K\fw-watchdog.log" -Tail 1)
Remove-Item $new -ErrorAction SilentlyContinue
