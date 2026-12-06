<#
.SYNOPSIS
  Install Kraxwire: copy the binaries, install and start the service, register the GUI
  logon task and a Start-menu shortcut, then start the GUI.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File install.ps1
  powershell -ExecutionPolicy Bypass -File install.ps1 -InstallDir D:\Tools\Kraxwire -NoAutostart
#>
param(
    [string]$InstallDir = (Join-Path $env:ProgramFiles 'Kraxwire'),
    [switch]$NoAutostart,   # do not register the "Kraxwire GUI" logon task
    [switch]$NoStartMenu,   # no Start-menu shortcut
    [switch]$NoLaunch       # do not start the GUI at the end
)
$ErrorActionPreference = 'Stop'

# --- self-elevate ------------------------------------------------------------------------------
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$admin = ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) {
    Write-Host 'Kraxwire setup needs administrator rights; asking for elevation...'
    $argv = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"", '-InstallDir', "`"$InstallDir`"")
    if ($NoAutostart) { $argv += '-NoAutostart' }
    if ($NoStartMenu) { $argv += '-NoStartMenu' }
    if ($NoLaunch) { $argv += '-NoLaunch' }
    $p = Start-Process powershell.exe -Verb RunAs -ArgumentList $argv -Wait -PassThru
    exit $p.ExitCode
}

$src = $PSScriptRoot
$files = 'kraxwire.exe', 'kraxwire-service.exe', 'kraxctl.exe', 'README.md', 'TESTING.md', 'uninstall.ps1', 'uninstall.cmd'
foreach ($f in 'kraxwire.exe', 'kraxwire-service.exe', 'kraxctl.exe') {
    if (-not (Test-Path (Join-Path $src $f))) { throw "$f is missing next to install.ps1" }
}

# --- stop a running copy (upgrade) ---------------------------------------------------------------
$svc = Get-Service KraxwireSvc -ErrorAction SilentlyContinue
if ($svc -and $svc.Status -ne 'Stopped') {
    Write-Host 'Stopping the running Kraxwire service...'
    Stop-Service KraxwireSvc -Force
}
Get-Process kraxwire -ErrorAction SilentlyContinue |
    Where-Object { $_.Path -and $_.Path -like (Join-Path $InstallDir '*') } |
    Stop-Process -Force

# --- copy --------------------------------------------------------------------------------------
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
if ((Resolve-Path $src).Path -ne (Resolve-Path $InstallDir).Path) {
    foreach ($f in $files) {
        $from = Join-Path $src $f
        if (Test-Path $from) { Copy-Item $from $InstallDir -Force }
    }
}
Write-Host "Installed files to $InstallDir"
$service = Join-Path $InstallDir 'kraxwire-service.exe'
$gui = Join-Path $InstallDir 'kraxwire.exe'

# --- service -----------------------------------------------------------------------------------
# `install` also re-points an existing service (upgrade, or installed from another folder) at this copy.
& $service install
if ($LASTEXITCODE -ne 0) { throw "kraxwire-service install failed ($LASTEXITCODE)" }
$path = (Get-CimInstance Win32_Service | Where-Object Name -eq 'KraxwireSvc').PathName
if ($path -notlike "*$service*") { throw "the service runs '$path', not $service" }
& $service start
if ($LASTEXITCODE -ne 0) { throw "kraxwire-service start failed ($LASTEXITCODE)" }

# --- GUI at logon: elevated, minimised to the tray (same task the Settings page toggles) ----------
if (-not $NoAutostart) {
    # The token's account name (COMPUTER\user or DOMAIN\user). $env:USERDOMAIN is "WORKGROUP"
    # in some sessions (OpenSSH), which Register-ScheduledTask cannot map to a SID.
    $user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $action = New-ScheduledTaskAction -Execute $gui -Argument '--minimized'
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
    $principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero)
    Register-ScheduledTask -TaskName 'Kraxwire GUI' -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
    Write-Host "Registered the logon task 'Kraxwire GUI' for $user"
}

# --- Start menu --------------------------------------------------------------------------------
if (-not $NoStartMenu) {
    $lnk = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Kraxwire.lnk'
    $sh = New-Object -ComObject WScript.Shell
    $s = $sh.CreateShortcut($lnk)
    $s.TargetPath = $gui
    $s.WorkingDirectory = $InstallDir
    $s.Description = 'Kraxwire network monitor and firewall'
    $s.Save()
    Write-Host "Created $lnk"
}

& $service status
if (-not $NoLaunch) { Start-Process $gui }
Write-Host 'Kraxwire is installed.'
