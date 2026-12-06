# Step a: upgrade 1.0.1 -> 1.1.0 by running the setup.exe downloaded from the release server with
# /S /SITE=<site> (so updater.json points at the same server for step b).
param([string]$Site = 'http://127.0.0.1:18080', [string]$Version = '1.1.0')
$dir = 'C:\kraxwire-e2e'
$m = curl.exe -s "$Site/api/v1/version?channel=stable&arch=x64-setup" | ConvertFrom-Json
"manifest: $($m.version) $($m.download_url) size $($m.size) sha256 $($m.sha256)"
$setup = Join-Path $dir "Kraxwire-$Version-setup.exe"
curl.exe -s -o $setup "$Site$($m.download_url)"
$h = (Get-FileHash $setup -Algorithm SHA256).Hash.ToLower()
"downloaded: $((Get-Item $setup).Length) bytes sha256 $h; matches manifest: $($h -eq $m.sha256 -and (Get-Item $setup).Length -eq $m.size)"
"setup version info: $((Get-Item $setup).VersionInfo.CompanyName) / $((Get-Item $setup).VersionInfo.ProductName) / $((Get-Item $setup).VersionInfo.ProductVersion)"
$t0 = Get-Date
$p = Start-Process $setup -ArgumentList '/S', "/SITE=$Site" -Wait -PassThru
"setup exit code: $($p.ExitCode) after $([int]((Get-Date) - $t0).TotalSeconds) s"
"--- setup.log"
Get-Content "$env:ProgramData\Kraxwire\logs\setup.log" -ErrorAction SilentlyContinue | Where-Object { $_ -notmatch '^\s*$' } | Select-Object -Last 60
