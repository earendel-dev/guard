@echo off
setlocal
if defined GUARD_CONFIG goto launch
if defined PRESSGUARD_CONFIG goto launch
for /f "usebackq delims=" %%C in (`"%~dp0guard-cli.exe" -command init-workspace`) do set "GUARD_CONFIG=%%C"
if not defined GUARD_CONFIG (
  echo Workspace initialization failed. Existing files were retained.
  pause
  exit /b 1
)
:launch
if defined GUARD_APPLICATION_UPDATE_ROOT goto selected
if defined GUARD_APPLICATION_TRUST_KEY goto selected
start "guard Development" "%~dp0guard.exe"
exit /b 0

:selected
if not defined GUARD_APPLICATION_UPDATE_ROOT goto missing_selection_settings
if not defined GUARD_APPLICATION_TRUST_KEY goto missing_selection_settings
"%~dp0guard-cli.exe" -command launch-selected-application -update-root "%GUARD_APPLICATION_UPDATE_ROOT%" -trust-key "%GUARD_APPLICATION_TRUST_KEY%"
exit /b %errorlevel%

:missing_selection_settings
echo Set the private application update directory and the reviewed publisher key file.
exit /b 1
