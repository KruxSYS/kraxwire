# The same workload for Kraxwire and GlassWire. -Prog kraxwire|glasswire names the fresh test exes.
param([Parameter(Mandatory)][ValidateSet('download','newapp','ask','hosts','probe')] [string]$Step,
      [Parameter(Mandatory)][ValidateSet('kraxwire','glasswire')] [string]$Prog)
. "$PSScriptRoot\m2-common.ps1"
New-Item -ItemType Directory -Force C:\KraxTest | Out-Null
function Probe([string]$exe, [string]$url) { $c = & $exe -s -o NUL -w '%{http_code}' --max-time 8 $url; "$Prog $Step $exe $url -> http=$c exit=$LASTEXITCODE" }
switch ($Step) {
  'download' { while ((Get-Date).Second -ne 0) { Start-Sleep -Milliseconds 200 }
               Log "$Prog download start"; Probe curl.exe https://proof.ovh.net/files/100Mb.dat
               1..3 | ForEach-Object { Probe curl.exe https://example.com } }
  'newapp'   { $e = "C:\KraxTest\m2_newapp_$Prog.exe"; Copy-Item C:\Windows\System32\curl.exe $e -Force; Probe $e https://example.com }
  'ask'      { $e = "C:\KraxTest\m2_ask_$Prog.exe"; Copy-Item C:\Windows\System32\curl.exe $e -Force; Probe $e https://example.com
               'answer the popup (Allow), then run: & C:\KraxTest\m2_ask_' + $Prog + '.exe https://example.com' }
  'hosts'    { $h = "$env:SystemRoot\System32\drivers\etc\hosts"; $orig = [IO.File]::ReadAllBytes($h)
               Add-Content $h "`r`n# m2 test"; Start-Sleep 7; [IO.File]::WriteAllBytes($h, $orig); "hosts edited and reverted" }
  'probe'    { $job = Start-Job { $l = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 18081); $l.Start()
                 $c = $l.AcceptTcpClient(); $s = $c.GetStream(); [void]$s.Read([byte[]]::new(1024), 0, 1024)
                 $r = [Text.Encoding]::ASCII.GetBytes("HTTP/1.0 200 OK`r`nContent-Length: 2`r`n`r`nok"); $s.Write($r, 0, $r.Length); $c.Close(); $l.Stop() }
               Start-Sleep 2; Probe curl.exe https://example.com; Probe curl.exe http://127.0.0.1:18081/
               Stop-Job $job -ErrorAction SilentlyContinue; Remove-Job $job -Force }
}
