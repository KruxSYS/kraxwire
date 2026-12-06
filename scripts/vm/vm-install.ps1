# Full purge + fresh install on the VM: stop the service, run the package's uninstall -Purge
# (service + WFP objects + tasks + files go; %ProgramData%\Kraxwire data stays), then run
# install.ps1 headless (-NoAutostart -NoStartMenu -NoLaunch) and verify.
# Evidence 2026-12-06: purge left "no service, no WFP provider/sublayer/filters left";
# install reported SHA-256 match on every file, service Running, version Version1.0.1,
# "firewall on (wfp (20 filters))", sha256 match True.
$ErrorActionPreference = "Stop"
$dir = "C:\kraxwire-e2e\unpacked\Kraxwire-1.0.1"
$prog = "C:\Program Files\Kraxwire"
Stop-Service KraxwireSvc -ErrorAction SilentlyContinue
if (Test-Path "$prog\kraxwire-service.exe") { & "$prog\kraxwire-service.exe" --version }
if (Test-Path "$dir\uninstall.cmd") {
  # -Purge keeps the data; the service + tasks + files go.
  & "$dir\uninstall.cmd" -Purge 2>&1 | Select-Object -Last 3
} else {
  sc.exe delete KraxwireSvc 2>&1 | Select-Object -Last 1
  Remove-Item $prog -Recurse -Force -ErrorAction SilentlyContinue
}
"--- after purge: $(sc.exe query KraxwireSvc 2>&1 | Select-Object -Last 1)"
"--- install:"
& "$dir\install.ps1" -NoAutostart -NoStartMenu -NoLaunch
"--- after install:"
"service: " + (Get-Service KraxwireSvc).Status
"version: " + (& "$prog\kraxwire-service.exe" --version)
$sums = Get-Content "$dir\SHA256SUMS.txt" | Where-Object { $_ -match "kraxwire-service.exe$" }
$expected = ($sums -split "\s+")[0]
$actual = (Get-FileHash "$prog\kraxwire-service.exe" -Algorithm SHA256).Hash.ToLowerInvariant()
"sha256 match: $($expected -eq $actual)"
