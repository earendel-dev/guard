@echo off
"%SystemRoot%\System32\wsl.exe" -d Ubuntu-24.04 --exec /bin/bash -c "exec ~/Guard/Guard --remove"
if errorlevel 1 pause
