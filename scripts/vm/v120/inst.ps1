param([string]$Setup, [string]$Tag)
$sw = [Diagnostics.Stopwatch]::StartNew()
$p = Start-Process -FilePath $Setup -ArgumentList "/S","/SITE=http://127.0.0.1:18080" -Wait -PassThru
"$Tag setup exit $($p.ExitCode) after $([int]$sw.Elapsed.TotalSeconds) s"
& "C:\Program Files\Kraxwire\kraxwire-service.exe" version
(Get-Service KraxwireSvc).Status
& "C:\Program Files\Kraxwire\kraxctl.exe" status 2>&1 | Select-String '"mode"|"firewall"|service_version'
Get-Content C:\ProgramData\Kraxwire\updates\updater.json -ErrorAction SilentlyContinue
Get-ScheduledTask -TaskName "Kraxwire GUI" -ErrorAction SilentlyContinue | % { "task: runlevel=$($_.Principal.RunLevel) $($_.Actions.Execute) $($_.Actions.Arguments)" }
(Invoke-WebRequest -UseBasicParsing http://127.0.0.1:18080/api/v1/version?channel=stable`&arch=x64-setup -TimeoutSec 10).Content.Substring(0,60)
