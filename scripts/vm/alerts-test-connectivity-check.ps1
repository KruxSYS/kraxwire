# Read back the A4 result and remove the test tasks.
cd C:\pipeline\kraxwire
$out = "C:\pipeline\kraxwire\m8-evidence-connectivity.txt"
function Log($m) { $m | Tee-Object -FilePath $out -Append }
Log "=== A4 connectivity, $(Get-Date -Format o)"
Log "adapter log:"; Get-Content m8-adapter.log -ErrorAction SilentlyContinue | % { Log "  $_" }
Log "adapter now: $((Get-NetAdapter -Name Ethernet).Status)"
Log ((.\kraxctl.exe alerts --type internet --limit 4 | Out-String).TrimEnd())
Log ((.\kraxctl.exe alerts --type devices --limit 4 | Out-String).TrimEnd())
Log "service log:"; Get-Content C:\ProgramData\Kraxwire\logs\service.log -Tail 40 | Select-String "connectivity|InternetAccess|DeviceList" | % { Log "  $_" }
Unregister-ScheduledTask -TaskName KraxwireM8AdapterCycle -Confirm:$false -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName KraxwireM8Watchdog -Confirm:$false -ErrorAction SilentlyContinue
Log "tasks removed: $(@(Get-ScheduledTask -TaskName KraxwireM8* -ErrorAction SilentlyContinue).Count) left"
