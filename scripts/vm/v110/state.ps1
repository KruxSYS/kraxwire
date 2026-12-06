# Kraxwire state snapshot on the VM (1.1.0 VM proof, .pipeline/v110-plan.md M6): service, version
# (exe and running), mode, rule count, history size, tasks, Apps & features entry, install folder,
# data folder, updater config. Read-only.
param([string]$Label = 'state')
$K = 'C:\Program Files\Kraxwire'
"==== $Label  $(Get-Date -Format o)"
$svc = Get-Service KraxwireSvc -ErrorAction SilentlyContinue
"service: $(if ($svc) { $svc.Status } else { 'not installed' })"
"service path: $((Get-CimInstance Win32_Service -Filter "Name='KraxwireSvc'").PathName)"
if (Test-Path "$K\kraxwire-service.exe") { "exe version: $(& "$K\kraxwire-service.exe" --version)" }
if (Test-Path "$K\kraxwire.exe") { "kraxwire.exe ProductVersion: $((Get-Item "$K\kraxwire.exe").VersionInfo.ProductVersion)" }
if ($svc -and $svc.Status -eq 'Running' -and (Test-Path "$K\kraxctl.exe")) {
  $st = & "$K\kraxctl.exe" status | Out-String | ConvertFrom-Json
  "running service_version: $($st.service_version); mode $($st.mode); firewall $($st.firewall)"
  $rules = & "$K\kraxctl.exe" rules | Out-String
  "rules: $((($rules | ConvertFrom-Json).rules).Count)"
  $apps = & "$K\kraxctl.exe" apps | Out-String
  "apps known: $((($apps | ConvertFrom-Json).apps).Count)"
}
$db = "$env:ProgramData\Kraxwire\kraxwire.db"
"data folder: $(Test-Path "$env:ProgramData\Kraxwire"); db bytes: $(if (Test-Path $db) { (Get-Item $db).Length } else { 'none' })"
foreach ($t in 'Kraxwire GUI', 'Kraxwire update') {
  $task = Get-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue
  if ($task) {
    $info = Get-ScheduledTaskInfo -TaskName $t
    "task '$t': $($task.State), user $($task.Principal.UserId), runlevel $($task.Principal.RunLevel), action $($task.Actions[0].Execute) $($task.Actions[0].Arguments), last result $($info.LastTaskResult), last run $($info.LastRunTime)"
  } else { "task '$t': none" }
}
$u = Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\Kraxwire' -ErrorAction SilentlyContinue
if ($u) { "apps&features: $($u.DisplayName) $($u.DisplayVersion) publisher $($u.Publisher); uninstall $($u.UninstallString)" } else { "apps&features: none" }
"start menu: $(Test-Path "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Kraxwire.lnk")"
"install folder: $(if (Test-Path $K) { (Get-ChildItem $K | ForEach-Object Name) -join ', ' } else { 'none' })"
$cfg = "$env:ProgramData\Kraxwire\updates\updater.json"
if (Test-Path $cfg) { "updater.json: $((Get-Content $cfg -Raw) -replace '\s+', ' ')" } else { "updater.json: none" }
$gui = Get-CimInstance Win32_Process -Filter "Name='kraxwire.exe'" | ForEach-Object { "$($_.ProcessId) session $($_.SessionId) owner $((Invoke-CimMethod -InputObject $_ -MethodName GetOwner).User)" }
"gui processes: $(if ($gui) { $gui -join '; ' } else { 'none' })"
