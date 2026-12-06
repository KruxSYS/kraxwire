@echo off
rem Uninstalls Kraxwire (asks for administrator rights). Add -Purge to delete the data too.
rem uninstall.ps1 deletes this folder: leave it as the current directory first (Explorer starts
rem us inside it), and "(goto) 2>nul" ends this batch file before PowerShell runs, so cmd does
rem not fail reading the deleted file afterwards. %~dp0 and %* are expanded before that.
cd /d "%TEMP%" & (goto) 2>nul & powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0uninstall.ps1" %*
