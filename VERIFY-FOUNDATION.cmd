@echo off
cd /d "%~dp0"
where py >nul 2>nul
if errorlevel 1 (
  python scripts\verify-foundation.py
) else (
  py -3 scripts\verify-foundation.py
)
set RESULT=%ERRORLEVEL%
echo.
echo Exit code: %RESULT%
echo Report: foundation-verification.txt (if Python started)
pause
exit /b %RESULT%
