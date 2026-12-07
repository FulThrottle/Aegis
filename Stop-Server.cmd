@echo off
pwsh -NoProfile -File "%~dp0deploy\platform\Stop.ps1"
if errorlevel 1 pause
