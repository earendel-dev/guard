@echo off
setlocal
pushd "%~dp0"
"%SystemRoot%\System32\wsl.exe" -d Ubuntu-24.04 --exec /bin/bash "./Install Guard.sh"
if errorlevel 1 (
  echo Guard needs Ubuntu-24.04 under WSL 2 and a regular Ubuntu user.
  pause
)
popd
