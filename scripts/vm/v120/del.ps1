$k = "C:\Program Files\Kraxwire\kraxctl.exe"
$app = "C:\kraxwire-v120\curl_v120.exe"
function wfp($tag) {
  netsh wfp show filters file="C:\kraxwire-v120\f-$tag.xml" | Out-Null
  $x = Get-Content "C:\kraxwire-v120\f-$tag.xml" -Raw
  $items = [regex]::Matches($x, "(?s)<item>\s*<filterKey>.*?</item>\s*(?=<item>\s*<filterKey>|</filters>)")
  $kx = @($items | ? { $_.Value -match "3f067226-eb38-445c-b77b-865aaa5347d7" })
  $blk = @($kx | ? { $_.Value -match "Kraxwire AppBlock" })
  "$tag`: kraxwire filters $($kx.Count), AppBlock $($blk.Count), mentioning curl_v120 (UTF-16 hex 'curl_v120' as app id): $((@($kx | ? { $_.Value -match '630075007200 6c005f00' -or $_.Value -match '6300750072006c005f0076003100320030' })).Count)"
}
& $k rule block $app out 2>&1 | Select-Object -First 3
Start-Sleep 1
wfp "blocked"
"curl with the rule: " + (& $app -s -o NUL -w "%{http_code}" --max-time 6 http://1.1.1.1/ 2>&1) + " exit $LASTEXITCODE"
& $k rules 2>&1 | Select-String "curl_v120"
& $k delete-app $app 2>&1 | Select-Object -First 3
Start-Sleep 1
wfp "deleted"
"rules mentioning curl_v120 after delete: $((& $k rules 2>&1 | Select-String 'curl_v120').Count)"
"apps list mentioning curl_v120 after delete: $((& $k apps 2>&1 | Select-String 'curl_v120').Count)"
"curl after delete (ClickToBlock: allowed): " + (& $app -s -o NUL -w "%{http_code}" --max-time 6 http://1.1.1.1/ 2>&1) + " exit $LASTEXITCODE"
Get-Content C:\ProgramData\Kraxwire\logs\service.log -Tail 6
