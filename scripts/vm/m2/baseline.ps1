# Capture a system-state snapshot for the GlassWire before/after diff.
# Usage: powershell -ExecutionPolicy Bypass -File baseline.ps1 -Out C:\pipeline\kraxwire\baseline_pre
param([Parameter(Mandatory)] [string]$Out)
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force -Path $Out | Out-Null
Push-Location $Out
netsh wfp show filters file="$Out\wfp_filters.xml" | Out-Null
netsh wfp show state file="$Out\wfp_state.xml" | Out-Null
driverquery /v /fo csv > driverquery.csv
sc.exe query type= all state= all > sc_query.txt
pnputil /enum-drivers > pnputil_drivers.txt
[System.IO.Directory]::GetFiles('\\.\pipe\') | Sort-Object > pipes.txt
netsh advfirewall firewall show rule name=all > advfirewall_rules.txt
netsh advfirewall show allprofiles > advfirewall_profiles.txt
Get-ChildItem HKLM:\SYSTEM\CurrentControlSet\Services | Select-Object -ExpandProperty PSChildName | Sort-Object > services_keys.txt
foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run') {
  "== $k" | Out-File -Append run_keys.txt
  (Get-ItemProperty $k -ErrorAction SilentlyContinue | Out-String) | Out-File -Append run_keys.txt
}
Get-ScheduledTask | Select-Object TaskPath,TaskName,State | Sort-Object TaskPath,TaskName | Format-Table -AutoSize | Out-String -Width 300 > scheduled_tasks.txt
Get-ChildItem 'C:\ProgramData' -Force -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name | Sort-Object > programdata.txt
Get-ChildItem HKLM:\SOFTWARE, HKLM:\SOFTWARE\WOW6432Node -ErrorAction SilentlyContinue | Select-Object -ExpandProperty PSChildName | Sort-Object > software_keys.txt
"ping: " + (Test-Connection 1.1.1.1 -Count 1 -Quiet) | Out-File connectivity.txt
$web = try { "http: " + (Invoke-WebRequest -UseBasicParsing -TimeoutSec 15 http://www.msftconnecttest.com/connecttest.txt).Content } catch { "http: FAIL $_" }
$web | Out-File -Append connectivity.txt
Get-NetTCPConnection -State Listen,Established | Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,State,OwningProcess,@{n='Proc';e={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName}} | Format-Table -AutoSize | Out-String -Width 300 > tcp.txt
Pop-Location
"done $Out"
