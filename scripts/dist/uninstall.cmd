@echo off
rem Uninstalls Kraxwire (asks for administrator rights). Add -Purge to delete the data too.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0uninstall.ps1" %* & exit /b
