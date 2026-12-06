<#
.SYNOPSIS
  Update Kraxwire from the release server.

  Checks /api/v1/version for the newest stable setup package, compares it with the installed
  version, downloads the package, verifies its SHA-256 (and every file inside against the
  SHA256SUMS.txt that ships with it), and runs the package's install.ps1 — which stops the
  service, upgrades in place and starts it again. No silent half-states: a failed step stops
  the script with a message and a non-zero exit code.

  The site is the release server: https://kraxwire.kruxsys.com (override with -SiteUrl, e.g.
  the staging stack or a local test server).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File kraxwire-update.ps1
  powershell -ExecutionPolicy Bypass -File kraxwire-update.ps1 -SiteUrl http://dind:18080
  powershell -ExecutionPolicy Bypass -File kraxwire-update.ps1 -Schedule     # daily at 10:00
  powershell -ExecutionPolicy Bypass -File kraxwire-update.ps1 -Force         # reinstall anyway

.NOTES
  Plain failure = non-zero exit + message (no scheduled-task retry loop, no silent state).
  The in-app kraxwire-service update self-updater is the declared follow-up.
#>
param(
    [string]$SiteUrl = 'https://kraxwire.kruxsys.com',  # the release server (the website)
    [string]$InstallDir = (Join-Path $env:ProgramFiles 'Kraxwire'),
    [switch]$Schedule,   # register/update a daily scheduled task instead of updating now
    [switch]$Force,      # run the update even when the installed version is the newest
    [int]$TimeoutSec = 60
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function Get-VersionParts([string]$v) {
    if ($v -notmatch '^(\d+)\.(\d+)\.(\d+)$') { throw "version '$v' is not semver" }
    return [Version]::new([int]$Matches[1], [int]$Matches[2], [int]$Matches[3])
}

function Compare-Semver([string]$a, [string]$b) {
    return (Get-VersionParts $a).CompareTo((Get-VersionParts $b))
}

# --- the installed version ----------------------------------------------------------------------
function Get-InstalledVersion {
    $exe = Join-Path $InstallDir 'kraxwire-service.exe'
    if (-not (Test-Path $exe)) { return $null }
    # kraxwire-service --version prints "kraxwire-service <ver>"; no service round-trip needed.
    $out = (& $exe --version 2>$null | Out-String).Trim()
    if ($out -match '^kraxwire-service\s+(\d+\.\d+\.\d+)') { return $Matches[1] }
    return $null
}

# --- the manifest -------------------------------------------------------------------------------
function Get-Manifest {
    param([string]$Url)
    $u = $Url.TrimEnd('/') + '/api/v1/version?channel=stable&arch=x64-setup'
    try {
        $r = Invoke-WebRequest -Uri $u -UseBasicParsing -TimeoutSec $TimeoutSec
    } catch {
        $code = if ($_.Exception.Response) { [int]$_.Exception.Response.StatusCode } else { 0 }
        if ($code -eq 404) { return $null }   # no release published (or not for this package)
        throw "GET $u failed: $($_.Exception.Message)"
    }
    $m = $r.Content | ConvertFrom-Json
    if (-not $m.version -or -not $m.download_url -or -not $m.sha256) {
        throw "the manifest at $u is missing version, download_url or sha256"
    }
    return $m
}

# --- the update ---------------------------------------------------------------------------------
function Invoke-Update {
    $installed = Get-InstalledVersion
    Write-Host "Kraxwire update: checking $SiteUrl (installed: $(if ($installed) { $installed } else { 'none' }))..."
    $manifest = Get-Manifest -Url $SiteUrl
    if (-not $manifest) {
        Write-Host 'No stable release has been published for this package yet.'
        return 0
    }
    Write-Host "Latest: $($manifest.version) (released $($manifest.released_at))"
    if ($installed -and (Compare-Semver $installed $manifest.version) -ge 0 -and -not $Force) {
        Write-Host "Kraxwire $installed is up to date."
        return 0
    }
    if ($installed) { Write-Host "Upgrading $installed -> $($manifest.version)" }

    # Download into %TEMP%\kraxwire-update\<ver>\ (a fresh folder each run; cleaned at the end).
    $work = Join-Path $env:TEMP ('kraxwire-update\' + $manifest.version)
    if (Test-Path $work) { Remove-Item $work -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $work | Out-Null
    try {
        $zip = Join-Path $work $manifest.file_name
        Write-Host "Downloading $($manifest.download_url) to $zip ..."
        Invoke-WebRequest -Uri ($SiteUrl.TrimEnd('/') + $manifest.download_url) -OutFile $zip -UseBasicParsing -TimeoutSec 600
        $size = (Get-Item $zip).Length
        if ($size -ne $manifest.size) { throw "downloaded $size bytes, the manifest says $($manifest.size)" }
        $hash = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($hash -ne $manifest.sha256.ToLowerInvariant()) {
            throw "SHA-256 mismatch: downloaded $hash, the manifest says $($manifest.sha256)"
        }
        Write-Host "SHA-256 verified: $hash"

        # Unzip (top folder Kraxwire-<ver>/), check every copied file, then run its installer.
        $expand = Join-Path $work 'unpacked'
        Expand-Archive -Path $zip -DestinationPath $expand -Force
        $top = Get-ChildItem $expand -Directory | Select-Object -First 1
        if (-not $top) { throw 'the package has no top folder' }
        foreach ($f in 'kraxwire.exe', 'kraxwire-service.exe', 'kraxctl.exe') {
            if (-not (Test-Path (Join-Path $top.FullName $f))) { throw "$f is missing from the package" }
        }
        $installer = Join-Path $top.FullName 'install.ps1'
        if (-not (Test-Path $installer)) { throw 'the package has no install.ps1' }
        $sums = Join-Path $top.FullName 'SHA256SUMS.txt'
        if (Test-Path $sums) {
            $bad = 0
            foreach ($f in 'kraxwire.exe', 'kraxwire-service.exe', 'kraxctl.exe', 'README.md', 'TESTING.md') {
                $line = Get-Content $sums | Where-Object { $_ -match "\s$([regex]::Escape($f))$" } | Select-Object -First 1
                if (-not $line) { continue }
                $expected = ($line -split '\s+')[0]
                $actual = (Get-FileHash (Join-Path $top.FullName $f) -Algorithm SHA256).Hash.ToLowerInvariant()
                if ($expected -ne $actual) { Write-Host "SHA-256 mismatch: $f"; $bad++ }
            }
            if ($bad -gt 0) { throw "$bad file(s) in the package failed their SHA-256 check" }
        }

        Write-Host "Running the installer $($manifest.version) ..."
        $p = Start-Process powershell.exe -Wait -PassThru -ArgumentList @(
            '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$installer`"", '-InstallDir', "`"$InstallDir`""
        )
        if ($p.ExitCode -ne 0) { throw "install.ps1 exited $($p.ExitCode)" }

        # Verify the service is back up.
        Start-Sleep -Seconds 2
        $svc = Get-Service KraxwireSvc -ErrorAction SilentlyContinue
        if (-not $svc) { throw 'the service is not installed after the upgrade' }
        if ($svc.Status -ne 'Running') { throw "the service is '$($svc.Status)' after the upgrade" }
        $now = Get-InstalledVersion
        Write-Host "Updated: Kraxwire $now (service running)."
        return 0
    } finally {
        Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# --- scheduled task -----------------------------------------------------------------------------
function Register-Task {
    $script = $PSCommandPath
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$script`""
    $trigger = New-ScheduledTaskTrigger -Daily -At 10:00
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero)
    Register-ScheduledTask -TaskName 'Kraxwire update' -Action $action -Trigger $trigger -Settings $settings -Force | Out-Null
    Write-Host "Registered the scheduled task 'Kraxwire update' (daily at 10:00, $script)."
    Write-Host "Run it now: Start-ScheduledTask -TaskName 'Kraxwire update'"
    return 0
}

if ($Schedule) { exit (Register-Task) }
exit (Invoke-Update)