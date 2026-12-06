# Shared settings for the M2 GlassWire live run (prepared 2026-12-06, not yet executed).
$M2      = 'C:\pipeline\kraxwire\m2'                       # evidence folder on the VM
$GwSrc   = 'C:\pipeline\kraxwire\gw\GlassWire'             # unpacked inputs/Glasswire.zip
$GwDir   = 'C:\Program Files (x86)\GlassWire'              # install directory (x86 product)
$GwName  = 'GlassWire|gwdrv|Domotz'                        # names that identify GlassWire objects
New-Item -ItemType Directory -Force -Path $M2 | Out-Null
function Log([string]$m) { $l = "$(Get-Date -Format o) $m"; $l; Add-Content -Path "$M2\m2.log" -Value $l }
# Another project's workload on the shared VM? (rule: no VM-wide changes while one runs)
function Test-OtherWorkload {
  @(Get-CimInstance Win32_Process | Where-Object {
      $_.ExecutablePath -like 'C:\pipeline\*' -and $_.ExecutablePath -notlike 'C:\pipeline\kraxwire*' })
}
# Processes started from the GlassWire folders, as PIDs (we only ever kill by PID).
function Get-GwPids {
  @(Get-CimInstance Win32_Process | Where-Object {
      $_.ExecutablePath -and ($_.ExecutablePath -like "$GwDir\*" -or $_.ExecutablePath -like "$GwSrc\*") } |
    ForEach-Object ProcessId)
}
function Stop-GwPids {
  foreach ($p in Get-GwPids) {
    $proc = Get-CimInstance Win32_Process -Filter "ProcessId=$p"
    if ($proc) { Invoke-CimMethod -InputObject $proc -MethodName Terminate | Out-Null; Log "terminated PID $p ($($proc.ExecutablePath))" }
  }
}
# netsh wfp show state writes two root elements on Windows 11 (<wfpstate> and <firewallState>),
# which [xml] rejects: drop the declaration and wrap everything in one root.
function Read-WfpXml([string]$file) {
  $t = (Get-Content $file -Raw) -replace '<\?xml[^>]*\?>', ''
  [xml]"<root>$t</root>"
}
