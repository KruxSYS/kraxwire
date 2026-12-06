# Step b preparation: the logon task "Kraxwire GUI" for this user (as the GUI's Settings page
# registers it: autostart.rs create_args) and the GUI started through it in the console session.
$exe = 'C:\Program Files\Kraxwire\kraxwire.exe'
schtasks.exe /Create /F /TN "Kraxwire GUI" /SC ONLOGON /RL HIGHEST /TR "`"$exe`" --minimized" | Out-String
schtasks.exe /Run /TN "Kraxwire GUI" | Out-String
Start-Sleep -Seconds 5
Get-CimInstance Win32_Process -Filter "Name='kraxwire.exe'" | ForEach-Object { "gui pid $($_.ProcessId) session $($_.SessionId) owner $((Invoke-CimMethod -InputObject $_ -MethodName GetOwner).User)" }
