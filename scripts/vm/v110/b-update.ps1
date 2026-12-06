# Step b: a real update through the production path. --check (site from updater.json), then the
# daily SYSTEM task "Kraxwire update" started with schtasks /Run; wait for it, then check the task
# result, the service version, update.log (written by SYSTEM), the cleaned updates folder and the
# GUI relaunched in the user's session. A second direct run must be a no-op.
$K = 'C:\Program Files\Kraxwire'
$log = "$env:ProgramData\Kraxwire\logs\update.log"
"before: $(& "$K\kraxwire-service.exe" --version)"
"--- check"
& "$K\kraxwire-update.exe" --check
"--check exit code: $LASTEXITCODE (expected 10)"
$n0 = (Get-Content $log).Count
$t0 = Get-Date
"--- schtasks /Run /TN 'Kraxwire update'  ($(Get-Date -Format o))"
schtasks.exe /Run /TN "Kraxwire update" | Out-String
Start-Sleep -Seconds 5
for ($i = 0; $i -lt 120; $i++) {
  $info = Get-ScheduledTaskInfo -TaskName 'Kraxwire update'
  $task = Get-ScheduledTask -TaskName 'Kraxwire update'
  if ($task.State -ne 'Running' -and $info.LastRunTime -ge $t0.AddSeconds(-5)) { break }
  Start-Sleep -Seconds 2
}
"task state: $($task.State); last run $($info.LastRunTime); last result $($info.LastTaskResult) (0 = success); waited $([int]((Get-Date) - $t0).TotalSeconds) s"
"task principal: $($task.Principal.UserId) $($task.Principal.RunLevel)"
"after: $(& "$K\kraxwire-service.exe" --version); service $((Get-Service KraxwireSvc).Status)"
$st = & "$K\kraxctl.exe" status | Out-String | ConvertFrom-Json
"running service_version (IPC): $($st.service_version); rules: $(((& "$K\kraxctl.exe" rules | Out-String | ConvertFrom-Json).rules).Count)"
"updates folder: $((Get-ChildItem "$env:ProgramData\Kraxwire\updates" | ForEach-Object Name) -join ', ')"
"update.log owner: $((Get-Acl $log).Owner)"
"--- update.log (this run)"
Get-Content $log | Select-Object -Skip $n0
"--- setup.log (tail)"
Get-Content "$env:ProgramData\Kraxwire\logs\setup.log" | Select-Object -Last 12
"--- gui"
Start-Sleep -Seconds 3
Get-CimInstance Win32_Process -Filter "Name='kraxwire.exe'" | ForEach-Object { "gui pid $($_.ProcessId) session $($_.SessionId) owner $((Invoke-CimMethod -InputObject $_ -MethodName GetOwner).User) path $($_.ExecutablePath)" }
"--- second direct run (expected exit 0, up to date)"
$n1 = (Get-Content $log).Count
& "$K\kraxwire-update.exe"
"second run exit code: $LASTEXITCODE"
"leftovers in the install folder: $((Get-ChildItem $K -Filter *.old-kraxwire | ForEach-Object Name) -join ', ')"
