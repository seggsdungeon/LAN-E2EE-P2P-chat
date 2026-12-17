@echo off
rem Double-click launcher: updates the branch, installs dependencies and starts LAN-Whisper.
rem Optional arguments are passed on, e.g. run.cmd Alice
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0run.ps1" %*
if errorlevel 1 pause
