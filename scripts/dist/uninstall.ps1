<#
.SYNOPSIS
  Uninstall Kraxwire: stop the GUI and the service, remove every Kraxwire WFP filter, the
  sublayer and the provider, delete the service, the logon task and the shortcut, and
  optionally the data (-Purge).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File uninstall.ps1
  powershell -ExecutionPolicy Bypass -File uninstall.ps1 -Purge
#>
param(
    [string]$InstallDir = (Join-Path $env:ProgramFiles 'Kraxwire'),
    [switch]$Purge,       # also delete %ProgramData%\Kraxwire (traffic history, rules, alerts, logs)
    [switch]$KeepFiles    # keep the program files
)
$ErrorActionPreference = 'Continue'

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$admin = ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) {
    Write-Host 'Uninstalling Kraxwire needs administrator rights; asking for elevation...'
    $argv = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"", '-InstallDir', "`"$InstallDir`"")
    if ($Purge) { $argv += '-Purge' }
    if ($KeepFiles) { $argv += '-KeepFiles' }
    $p = Start-Process powershell.exe -Verb RunAs -ArgumentList $argv -Wait -PassThru
    exit $p.ExitCode
}

# Never sit in the folder we are about to delete (it would stay behind, "in use").
Set-Location $env:TEMP

# The service exe that is registered (falls back to the one next to this script).
$service = Join-Path $InstallDir 'kraxwire-service.exe'
if (-not (Test-Path $service)) { $service = Join-Path $PSScriptRoot 'kraxwire-service.exe' }

# --- GUI ---------------------------------------------------------------------------------------
Get-Process kraxwire -ErrorAction SilentlyContinue | ForEach-Object {
    Write-Host "Closing the Kraxwire GUI (PID $($_.Id))"
    Stop-Process -Id $_.Id -Force
}

# --- service + WFP objects ---------------------------------------------------------------------
if (Test-Path $service) {
    & $service uninstall          # stop, delete filters/sublayer/provider, delete the service
    & $service wfp-cleanup        # again, in case the service was already gone
} else {
    Write-Warning "kraxwire-service.exe not found; removing the service with sc.exe only"
    sc.exe stop KraxwireSvc | Out-Null
    sc.exe delete KraxwireSvc | Out-Null
}

# --- task, shortcut, files ---------------------------------------------------------------------
Unregister-ScheduledTask -TaskName 'Kraxwire GUI' -Confirm:$false -ErrorAction SilentlyContinue
Remove-Item (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Kraxwire.lnk') -ErrorAction SilentlyContinue
if (-not $KeepFiles -and (Test-Path $InstallDir) -and $InstallDir -like '*Kraxwire*') {
    Remove-Item $InstallDir -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host "Removed $InstallDir"
}
$data = Join-Path $env:ProgramData 'Kraxwire'
if ($Purge) {
    Remove-Item $data -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host "Removed $data"
} elseif (Test-Path $data) {
    Write-Host "Kept the data in $data (run with -Purge to delete it)"
}

# --- check -------------------------------------------------------------------------------------
$tmp = Join-Path $env:TEMP 'kraxwire-wfp-check'
New-Item -ItemType Directory -Force -Path $tmp | Out-Null
netsh wfp show filters file="$tmp\filters.xml" | Out-Null
netsh wfp show state file="$tmp\state.xml" | Out-Null
$pat = '3f067226-eb38-445c-b77b-865aaa5347d7|4ee69159-2c21-4fab-b156-307ea01e02e0|Kraxwire'
$left = @(Select-String -Path "$tmp\filters.xml", "$tmp\state.xml" -Pattern $pat).Count
Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
if ((Get-Service KraxwireSvc -ErrorAction SilentlyContinue) -or $left -gt 0) {
    Write-Warning "Kraxwire leftovers: service present=$([bool](Get-Service KraxwireSvc -ErrorAction SilentlyContinue)), WFP matches=$left"
    exit 1
}
Write-Host 'Kraxwire is uninstalled (no service, no WFP provider/sublayer/filters left).'
