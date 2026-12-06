<#
.SYNOPSIS
  Install Kraxwire: copy the binaries, install and start the service, register the GUI
  logon task and a Start-menu shortcut, then start the GUI.

  Idempotent: run it again (a new release folder, or the same one) to upgrade in place —
  it stops the running service, copies the new files, re-points the service at them and
  keeps %ProgramData%\Kraxwire (rules, history, settings). Upgrades are also driven by
  scripts/win/kraxwire-update.ps1 (manifest + SHA-256 + this script).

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

# --- package check -------------------------------------------------------------------------
# SHA256SUMS.txt ships with the folder; when it is present, every file we copy is checked against
# it before anything is installed, so a truncated or tampered download is caught before the copy.
$sums_path = Join-Path $src 'SHA256SUMS.txt'
if (Test-Path $sums_path) {
    $bad = 0
    foreach ($f in $files) {
        $line = Get-Content $sums_path | Where-Object { $_ -match "\s$([regex]::Escape($f))$" } | Select-Object -First 1
        if (-not $line) { continue }
        $expected = ($line -split '\s+')[0]
        $actual = (Get-FileHash (Join-Path $src $f) -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($expected -eq $actual) { continue }
        Write-Host "SHA-256 mismatch: $f (expected $expected, got $actual)"
        $bad++
    }
    if ($bad -gt 0) { throw "$bad file(s) in the package failed their SHA-256 check" }
    Write-Host 'Package check: every copied file matches its SHA-256.'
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
# --- summary ------------------------------------------------------------------------------------
# kraxwire-service --version prints "kraxwire-service <ver>"; take the version and log it.
$exe_version = 'unknown'
try {
    $exe_version = (& $service --version 2>$null | Out-String).Trim() -replace '^kraxwire-service\s+', ''
    if ($exe_version -notmatch '^\d+\.\d+\.\d+') { throw 'unexpected' }
} catch { $exe_version = 'unknown' }
Write-Host "Kraxwire $exe_version is installed ($InstallDir)."
Write-Host 'Website: https://kraxwire.kruxsys.com/  ·  docs: https://kraxwire.kruxsys.com/docs'
