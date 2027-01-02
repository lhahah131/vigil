@echo off
setlocal

echo ================================================
echo   vigil Installer (WSL + SHA-256 + MCP Plugin)
echo ================================================
echo.

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\install-plugin.ps1" %*
set "EXIT_CODE=%ERRORLEVEL%"

echo.
if "%EXIT_CODE%"=="0" (
    echo [OK] Instalasi selesai.
) else (
    echo [ERROR] Instalasi gagal dengan kode %EXIT_CODE%.
)
echo.
pause
exit /b %EXIT_CODE%
