$t0 = Get-Date
$p = Start-Process -FilePath C:\kraxwire-v120\setup120b\Kraxwire-1.2.0-setup.exe -ArgumentList "/S" -Wait -PassThru
"setup (rebuilt 1.2.0) exit $($p.ExitCode)"
(Get-FileHash "C:\Program Files\Kraxwire\kraxwire-service.exe").Hash
Start-Sleep 4
$t1 = Get-Date
Stop-Service KraxwireSvc -Force; "stopped: $((Get-Service KraxwireSvc).Status)"
Start-Sleep 3
Start-Service KraxwireSvc; Start-Sleep 4; "started: $((Get-Service KraxwireSvc).Status)"
$c = @(Get-WinEvent -LogName Application -MaxEvents 20 | ? { $_.TimeCreated -ge $t1 -and $_.ProviderName -eq 'Application Error' -and $_.Message -match 'kraxwire-service' })
"kraxwire-service crash events since the manual stop: $($c.Count)"
$c0 = @(Get-WinEvent -LogName Application -MaxEvents 20 | ? { $_.TimeCreated -ge $t0 -and $_.TimeCreated -lt $t1 -and $_.ProviderName -eq 'Application Error' -and $_.Message -match 'kraxwire-service' })
"crash events during the setup (stopping the earlier 1.2.0 build, without the fix): $($c0.Count)"
& "C:\Program Files\Kraxwire\kraxctl.exe" status 2>&1 | Select-String 'service_version|"mode"|"firewall"'
