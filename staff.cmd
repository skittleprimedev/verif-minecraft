@echo off
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0staff.ps1" %*
pause
