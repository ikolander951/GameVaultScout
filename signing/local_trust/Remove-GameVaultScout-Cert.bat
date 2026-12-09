@echo off
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Uninstall-LocalTrustCert.ps1"
set "RC=%errorlevel%"
echo.
if not "%RC%"=="0" (
    echo Failed with exit code %RC%.
)
pause
exit /b %RC%
