@echo off
setlocal
cd /d "%~dp0"
py -3 tools\configure_local.py
if errorlevel 1 (
  echo Configuration failed. Install a verified Python 3 interpreter and verify the bundle signatures.
  pause
  exit /b 1
)
start "guard Alpha" "%~dp0guard.exe"
