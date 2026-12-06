# Undo GlassWire completely (idempotent). Run by the watchdog task or after the uninstaller.
# -StepOnly: just undo a firewall mode experiment (policy import + stop GWCtlSrv by PID).
param([switch]$StepOnly)
. "$PSScriptRoot\m2-common.ps1"
Log "revert start (StepOnly=$StepOnly)"
if (Test-Path "$M2\advfirewall-pre.wfw") { netsh advfirewall import "$M2\advfirewall-pre.wfw" | Out-Null; Log 'firewall policy re-imported' }
if ($StepOnly) {
  $svc = Get-CimInstance Win32_Service -Filter "Name='GWCtlSrv'" -ErrorAction SilentlyContinue
  if ($svc -and $svc.ProcessId) { $p = Get-CimInstance Win32_Process -Filter "ProcessId=$($svc.ProcessId)"
    if ($p) { Invoke-CimMethod -InputObject $p -MethodName Terminate | Out-Null; Log "terminated GWCtlSrv PID $($svc.ProcessId)" } }
  exit 0
}
Stop-GwPids
if (Test-Path "$GwDir\GWCtlSrv.exe") {
  foreach ($sw in '-t','-u') {
    $p = Start-Process "$GwDir\GWCtlSrv.exe" -ArgumentList $sw -PassThru -WindowStyle Hidden
    if (-not $p.WaitForExit(60000)) { Stop-Process -Id $p.Id -Force; Log "GWCtlSrv $sw timed out, PID $($p.Id) killed" } else { Log "GWCtlSrv $sw exit $($p.ExitCode)" }
  }
}
foreach ($s in 'GWCtlSrv','gwdrv') { sc.exe stop $s 2>&1 | Out-Null; sc.exe delete $s 2>&1 | Out-Null; Log "service $s deleted (query: $((sc.exe query $s) -join ' ' -replace '\s+',' '))" }
Remove-Item "$env:SystemRoot\System32\drivers\gwdrv.sys" -Force -ErrorAction SilentlyContinue
$oem = (pnputil /enum-drivers) -join "`n" -split "`n`n" | Where-Object { $_ -match 'gwdrv\.inf' } | ForEach-Object { if ($_ -match '(oem\d+\.inf)') { $Matches[1] } }
foreach ($o in $oem) { pnputil /delete-driver $o /uninstall /force | Out-Null; Log "driver store $o deleted" }
# WFP objects that are new since baseline_pre2 AND named GlassWire/gwdrv/Domotz (others: report only).
Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class M2Wfp {
  [DllImport("fwpuclnt.dll")] static extern uint FwpmEngineOpen0(string s, uint a, IntPtr i, IntPtr se, out IntPtr e);
  [DllImport("fwpuclnt.dll")] static extern uint FwpmEngineClose0(IntPtr e);
  [DllImport("fwpuclnt.dll")] static extern uint FwpmFilterDeleteByKey0(IntPtr e, ref Guid k);
  [DllImport("fwpuclnt.dll")] static extern uint FwpmCalloutDeleteByKey0(IntPtr e, ref Guid k);
  [DllImport("fwpuclnt.dll")] static extern uint FwpmSubLayerDeleteByKey0(IntPtr e, ref Guid k);
  [DllImport("fwpuclnt.dll")] static extern uint FwpmProviderDeleteByKey0(IntPtr e, ref Guid k);
  public static uint Delete(string kind, Guid k) {
    IntPtr e; uint r = FwpmEngineOpen0(null, 10, IntPtr.Zero, IntPtr.Zero, out e); if (r != 0) return r;
    try { switch (kind) { case "filter": return FwpmFilterDeleteByKey0(e, ref k); case "callout": return FwpmCalloutDeleteByKey0(e, ref k);
      case "sublayer": return FwpmSubLayerDeleteByKey0(e, ref k); default: return FwpmProviderDeleteByKey0(e, ref k); } }
    finally { FwpmEngineClose0(e); } } }
'@
function Get-WfpItems([string]$dir) {
  netsh wfp show filters file="$dir\f.xml" | Out-Null; netsh wfp show state file="$dir\s.xml" | Out-Null
  $f = Read-WfpXml "$dir\f.xml"; $s = Read-WfpXml "$dir\s.xml"
  $out = @()
  foreach ($i in $f.SelectNodes('//filters/item')) { $out += [pscustomobject]@{ kind='filter'; key=$i.filterKey; prov=$i.providerKey; name="$($i.displayData.name) $($i.displayData.description)" } }
  foreach ($i in $s.SelectNodes('//callouts/item')) { $out += [pscustomobject]@{ kind='callout'; key=$i.calloutKey; prov=$i.providerKey; name="$($i.displayData.name) $($i.displayData.description)" } }
  foreach ($i in $s.SelectNodes('//subLayers/item')) { $out += [pscustomobject]@{ kind='sublayer'; key=$i.subLayerKey; prov=$i.providerKey; name="$($i.displayData.name) $($i.displayData.description)" } }
  foreach ($i in $s.SelectNodes('//providers/item')) { $out += [pscustomobject]@{ kind='provider'; key=$i.providerKey; prov=$i.providerKey; name="$($i.displayData.name) $($i.displayData.description)" } }
  $out
}
$baseKeys = @{}
if (Test-Path "$M2\baseline_pre2\wfp_filters.xml") {
  $bf = Read-WfpXml "$M2\baseline_pre2\wfp_filters.xml"; $bs = Read-WfpXml "$M2\baseline_pre2\wfp_state.xml"
  foreach ($n in $bf.SelectNodes('//filterKey') + $bs.SelectNodes('//calloutKey') + $bs.SelectNodes('//subLayerKey') + $bs.SelectNodes('//providerKey')) { $baseKeys[$n.InnerText] = 1 }
}
New-Item -ItemType Directory -Force "$M2\wfp_now" | Out-Null
$new = Get-WfpItems "$M2\wfp_now" | Where-Object { -not $baseKeys.ContainsKey($_.key) }
# GlassWire's providers (by name); objects they own count as GlassWire's even without the name.
$gwProv = @($new | Where-Object { $_.kind -eq 'provider' -and $_.name -match $GwName } | ForEach-Object key)
foreach ($kind in 'filter','callout','sublayer','provider') {
  foreach ($o in $new | Where-Object { $_.kind -eq $kind }) {
    $g = [Guid]::Empty
    if (($o.name -match $GwName -or ($o.prov -and $gwProv -contains $o.prov)) -and [Guid]::TryParse($o.key, [ref]$g)) { $r = [M2Wfp]::Delete($kind, $g); Log "WFP $kind $($o.key) '$($o.name.Trim())' delete -> $r" }
    else { Log "WFP $kind $($o.key) '$($o.name.Trim())' is new but not GlassWire's: left for review" }
  }
}
Remove-Item $GwDir -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item "$env:ProgramData\GlassWire" -Recurse -Force -ErrorAction SilentlyContinue
foreach ($k in 'HKLM:\SOFTWARE\GlassWire','HKLM:\SOFTWARE\WOW6432Node\GlassWire') { Remove-Item $k -Recurse -Force -ErrorAction SilentlyContinue }
Get-NetAdapter | Where-Object Status -eq 'Disabled' | Enable-NetAdapter -Confirm:$false
Log 'revert done'
