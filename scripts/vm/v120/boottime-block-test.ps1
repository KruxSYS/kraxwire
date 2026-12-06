$exe = "C:\kraxwire-v120\probe2\kraxwire-service.exe"
function t { $o = & curl.exe -s -o NUL -w "%{http_code}" --max-time 6 http://1.1.1.1/ 2>&1; "code=$o exit=$LASTEXITCODE" }
"before: " + (t)
$wd = Start-Process powershell -WindowStyle Hidden -PassThru -ArgumentList "-NoProfile -Command Start-Sleep 60; & $exe gate-probe block-off"
"watchdog pid " + $wd.Id
& $exe gate-probe block-on
"with boot-time block: " + (t)
& $exe gate-probe block-off
"after removal: " + (t)
Stop-Process -Id $wd.Id -ErrorAction SilentlyContinue
"watchdog stopped"
