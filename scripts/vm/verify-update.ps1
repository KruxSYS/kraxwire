# Release-package integrity check on the VM (the kraxwire-update.ps1 client-side gate, run by hand).
# Downloaded setup zip → size/SHA-256 vs the manifest, unzip top folder, three exes present,
# every file against SHA256SUMS.txt, service version stamp.
# Evidence 2026-12-06: size 11423277 match, sha256 d1e415f9… match, SHA256SUMS bad 0,
# service version Version1.0.1.
$zip = "C:\kraxwire-e2e\pkg.zip"
$size = (Get-Item $zip).Length
$hash = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLowerInvariant()
"size: $size match: $($size -eq 11423277)"
"sha256: $hash"
"match: $($hash -eq 'd1e415f93101c9294c59a7ecbf49a14ef4f05db4019c6943c9cbce1e559cac9b')"
$expand = "C:\kraxwire-e2e\unpacked"
Expand-Archive -Path $zip -DestinationPath $expand -Force
$top = Get-ChildItem $expand -Directory | Select-Object -First 1
"top: $($top.Name)"
foreach ($f in "kraxwire.exe","kraxwire-service.exe","kraxctl.exe") { "{0}: {1}" -f $f, (Test-Path (Join-Path $top.FullName $f)) }
$sums = Join-Path $top.FullName "SHA256SUMS.txt"
$bad = 0
foreach ($f in "kraxwire.exe","kraxwire-service.exe","kraxctl.exe","README.md","TESTING.md") {
  $line = Get-Content $sums | Where-Object { $_ -match "\s$([regex]::Escape($f))$" } | Select-Object -First 1
  $expected = ($line -split "\s+")[0]
  $actual = (Get-FileHash (Join-Path $top.FullName $f) -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($expected -ne $actual) { "MISMATCH $f"; $bad++ }
}
"SHA256SUMS bad: $bad"
"service version: " + (& (Join-Path $top.FullName "kraxwire-service.exe") --version)
