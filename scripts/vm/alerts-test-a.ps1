# M8 alert checks that do not affect other projects on the shared VM:
# A1 new app, A2 exe changed, A6 hosts (type disabled → nothing, enabled → alerts), snooze, A3 data plan.
$ErrorActionPreference = "Continue"
cd C:\pipeline\kraxwire
$out = "C:\pipeline\kraxwire\m8-evidence-a.txt"
Remove-Item $out -ErrorAction SilentlyContinue
function Log($m) { $m | Tee-Object -FilePath $out -Append }
function K { $r = & .\kraxctl.exe @args 2>&1 | Out-String; Log ("> kraxctl " + ($args -join " ")); Log $r.TrimEnd(); $r }
function Wait($s, $why) { Log "(waiting $s s: $why)"; Start-Sleep $s }
Log "=== M8 alert test A, $(Get-Date -Format o)"
K settings debounce 5 | Out-Null
K settings alert hosts on | Out-Null

Log "`n=== A1: first network activity of a new exe"
$exe = "C:\pipeline\kraxwire\a1test_$(Get-Date -Format HHmmss).exe"
Copy-Item C:\Windows\System32\curl.exe $exe
Log "test exe: $exe"
& $exe -s -o NUL -w "http %{http_code}`n" https://example.com | % { Log "run 1: $_" }
Wait 5 "flush + metadata"
K alerts --type new-app --limit 3 | Out-Null

Log "`n=== A2: change the exe's bytes (append 64 bytes), run again after the 60 s re-check interval"
Wait 62 "re-check interval"
$fs = [IO.File]::Open($exe, 'Append'); $fs.Write([byte[]]::new(64), 0, 64); $fs.Close()
& $exe -s -o NUL -w "http %{http_code}`n" https://example.com | % { Log "run 2: $_" }
Wait 5 "flush + metadata"
K alerts --type app-changed --limit 4 | Out-Null

$hosts = "$env:SystemRoot\System32\drivers\etc\hosts"
$orig = [IO.File]::ReadAllBytes($hosts)
function Edit-Hosts { Add-Content -Path $hosts -Value "`r`n# kraxwire M8 test $(Get-Date -Format HHmmss)"; Wait 7 "monitor poll"; [IO.File]::WriteAllBytes($hosts, $orig); Wait 7 "monitor poll" }

Log "`n=== A6 disabled: hosts edit + revert must produce nothing"
K settings alert hosts off | Out-Null
$before = (& .\kraxctl.exe alerts --type hosts --limit 1000 | Select-Object -First 1)
Edit-Hosts
$after = (& .\kraxctl.exe alerts --type hosts --limit 1000 | Select-Object -First 1)
Log "hosts alerts before: $before | after: $after"

Log "`n=== A6 enabled: hosts edit + revert"
K settings alert hosts on | Out-Null
Edit-Hosts
K alerts --type hosts --limit 4 | Out-Null

Log "`n=== Snooze: alert stored (unread) but pushed with notify=false"
$ev = Start-Process .\kraxctl.exe -ArgumentList "events","--seconds","60" -RedirectStandardOutput events-snooze.txt -NoNewWindow -PassThru
Start-Sleep 1
K snooze 1h | Out-Null
Edit-Hosts
K snooze off | Out-Null
Edit-Hosts
Stop-Process -Id $ev.Id -ErrorAction SilentlyContinue
Get-Content events-snooze.txt | Select-String AlertRaised | % { $j = $_.Line | ConvertFrom-Json; Log ("event AlertRaised #{0} {1} notify={2} read={3}" -f $j.alert.id, $j.alert.kind, $j.notify, $j.alert.read) }
K alerts --type hosts --limit 4 | Out-Null
[IO.File]::WriteAllBytes($hosts, $orig)
Log "hosts restored: $((Get-FileHash $hosts).Hash)"

Log "`n=== A3: data plan 1 MB per day (today's traffic is far above it)"
$ev = Start-Process .\kraxctl.exe -ArgumentList "events","--seconds","400" -RedirectStandardOutput events-plan.txt -NoNewWindow -PassThru
Start-Sleep 1
K settings plan 1MB --period day | Out-Null
Wait 13 "data plan check (10 s)"
K alerts --type data-plan --limit 4 | Out-Null
curl.exe -s -o NUL -w "download %{size_download} B`n" https://proof.ovh.net/files/1Mb.dat | % { Log $_ }
Wait 13 "data plan check"
Log "after more traffic (still only one 75 % and one 100 % for this plan):"
K alerts --type data-plan --limit 4 | Out-Null

Log "`n=== A3 sequence: limit = used / 0.8, then download until 100 %"
$used = (Get-Content events-plan.txt | Select-String AlertRaised | % { ($_.Line | ConvertFrom-Json).alert.data.used } | Select-Object -Last 1)
if (-not $used) { Log "no data-plan alert seen: stopping the sequence step"; K settings plan off | Out-Null; exit 1 }
# 80 % used now; 100 % needs another 25 % of the limit (≤ 4 × 100 MB downloads).
$limit = [int64]([double]$used / 0.8)
Log "used today (WAN, both directions): $used B -> limit $limit B (needs $([int64]($limit * 0.2 / 1MB)) MB more)"
if ($limit * 0.2 -gt 400MB) { Log "too much traffic needed for 100 %: skipping the sequence step"; K settings plan off | Out-Null; exit 0 }
K settings plan $limit --period day | Out-Null
Wait 13 "data plan check"
K alerts --type data-plan --limit 2 | Out-Null
for ($i = 1; $i -le 4; $i++) {
  curl.exe -s -o NUL -w "download $i %{size_download} B`n" https://proof.ovh.net/files/100Mb.dat | % { Log $_ }
  Start-Sleep 12
  $lvl = (Get-Content events-plan.txt | Select-String AlertRaised | % { ($_.Line | ConvertFrom-Json).alert.data.level } | Select-Object -Last 1)
  if ($lvl -eq 100) { break }
}
Stop-Process -Id $ev.Id -ErrorAction SilentlyContinue
Get-Content events-plan.txt | Select-String AlertRaised | % { $j = $_.Line | ConvertFrom-Json; Log ("event AlertRaised #{0} level={1} used={2} limit={3} notify={4}" -f $j.alert.id, $j.alert.data.level, $j.alert.data.used, $j.alert.data.limit, $j.notify) }
K alerts --type data-plan --limit 6 | Out-Null
K settings plan off | Out-Null
Remove-Item $exe -ErrorAction SilentlyContinue
Log "=== done $(Get-Date -Format o)"
