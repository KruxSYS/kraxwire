# (d) The VM must be as before GlassWire. Prints PASS/FAIL per check; exit 0 only if all pass.
. "$PSScriptRoot\m2-common.ps1"
& "$PSScriptRoot\baseline.ps1" -Out "$M2\baseline_post" | Out-Null
$fail = 0
function Check([string]$what, [bool]$ok, [string]$detail = '') { $r = if ($ok) { 'PASS' } else { $script:fail++; 'FAIL' }; Log "$r $what $detail" }
$pre = "$M2\baseline_pre2"; $post = "$M2\baseline_post"
function Keys([string]$file, [string]$tag) { (Read-WfpXml $file).SelectNodes("//$tag") | ForEach-Object InnerText | Sort-Object -Unique }
$newF = Compare-Object (Keys "$pre\wfp_filters.xml" filterKey) (Keys "$post\wfp_filters.xml" filterKey) | Where-Object SideIndicator -eq '=>'
$newS = foreach ($t in 'providerKey','subLayerKey','calloutKey') { Compare-Object (Keys "$pre\wfp_state.xml" $t) (Keys "$post\wfp_state.xml" $t) | Where-Object SideIndicator -eq '=>' }
$gwText = (Select-String -Path "$post\wfp_filters.xml","$post\wfp_state.xml" -Pattern $GwName).Count
Check 'WFP: no GlassWire-named objects' ($gwText -eq 0) "matches=$gwText"
Check 'WFP: no providers/sublayers/callouts absent from the baseline' (@($newS).Count -eq 0) "new=$(@($newS).InputObject -join ',')"
Log "WFP filters new since baseline (review; Windows adds dynamic ones): $(@($newF).Count)"
Check 'driver service gwdrv deleted' ((sc.exe query gwdrv) -join ' ' -match '1060') ''
Check 'gwdrv.sys deleted' (-not (Test-Path "$env:SystemRoot\System32\drivers\gwdrv.sys"))
Check 'gwdrv not in the driver store' (-not ((pnputil /enum-drivers) -match 'gwdrv'))
Check 'gwdrv not loaded' (-not (Get-CimInstance Win32_SystemDriver -Filter "Name='gwdrv'"))
Check 'service GWCtlSrv deleted' ((sc.exe query GWCtlSrv) -join ' ' -match '1060')
Check 'no GlassWire process' ((Get-GwPids).Count -eq 0)
Check 'program folder gone' (-not (Test-Path $GwDir))
Check 'ProgramData\GlassWire gone' (-not (Test-Path "$env:ProgramData\GlassWire"))
Check 'registry keys gone' (-not (Test-Path 'HKLM:\SOFTWARE\GlassWire') -and -not (Test-Path 'HKLM:\SOFTWARE\WOW6432Node\GlassWire'))
foreach ($f in 'run_keys.txt','scheduled_tasks.txt','advfirewall_profiles.txt','services_keys.txt') {
  $d = Compare-Object (Get-Content "$pre\$f") (Get-Content "$post\$f"); Check "$f equal to baseline" (-not $d) "$(@($d).Count) lines differ" }
$rulesPre = (Get-Content "$pre\advfirewall_rules.txt" | Select-String '^Rule Name:').Count
$rulesPost = (Get-Content "$post\advfirewall_rules.txt" | Select-String '^Rule Name:').Count
Check 'firewall rule count equal' ($rulesPre -eq $rulesPost) "$rulesPre -> $rulesPost"
Check 'OpenSSH inbound rule present' ([bool](Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue))
$evt = wevtutil gp GlassWire 2>&1; Check 'GlassWire event provider unregistered' ($LASTEXITCODE -ne 0)
Check 'ping 1.1.1.1' (Test-Connection 1.1.1.1 -Count 2 -Quiet)
Check 'DNS example.com' ([bool](Resolve-DnsName example.com -DnsOnly -ErrorAction SilentlyContinue))
$c = curl.exe -s -o NUL -w '%{http_code}' --max-time 10 https://example.com; Check 'HTTPS example.com' ($c -eq '200') "http=$c"
Log "verify: $fail failure(s)"; exit $fail
