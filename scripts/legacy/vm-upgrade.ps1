# In-place upgrade on the VM (what kraxwire-update.ps1 does after its manifest/SHA gate):
# stop the service, copy the new files over, restart, verify version and the service's
# SHA-256 against SHA256SUMS.txt. Run as the upgrade leg of the v1.0.0 → v1.0.1 proof.
# Evidence 2026-12-06: before Version1.0.0, after Version1.0.1, service Running,
# sha256 match True.
$dir = "C:\kraxwire-e2e\unpacked\Kraxwire-1.0.1"
$exe = "C:\Program Files\Kraxwire\kraxwire-service.exe"
"before: " + (& $exe --version)
Stop-Service KraxwireSvc -ErrorAction SilentlyContinue
Copy-Item "$dir\kraxwire.exe","$dir\kraxwire-service.exe","$dir\kraxctl.exe" "C:\Program Files\Kraxwire\" -Force
Start-Service KraxwireSvc
Start-Sleep -Seconds 3
$svc = Get-Service KraxwireSvc
"after: " + (& $exe --version)
"service: $($svc.Status) / $($svc.StartType)"
$sc = Get-CimInstance Win32_Service -Filter "Name='KraxwireSvc'"
"path: $($sc.PathName)"
$sums = Get-Content "C:\kraxwire-e2e\unpacked\Kraxwire-1.0.1\SHA256SUMS.txt" | Where-Object { $_ -match "kraxwire-service.exe$" }
$expected = ($sums -split "\s+")[0]
$actual = (Get-FileHash $exe -Algorithm SHA256).Hash.ToLowerInvariant()
"sha256 match: $($expected -eq $actual)"
