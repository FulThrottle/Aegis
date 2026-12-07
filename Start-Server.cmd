@echo off
pwsh -NoProfile -File "%~dp0deploy\platform\Start.ps1" %*
if errorlevel 1 pause
