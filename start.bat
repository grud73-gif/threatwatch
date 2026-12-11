@echo off
setlocal
title ThreatWatch
cd /d "%~dp0"

rem --- find Python 3.10 or newer ---
set "PY="
where py >nul 2>nul && py -3 -c "import sys; sys.exit(sys.version_info < (3,10))" >nul 2>nul && set "PY=py -3"
if not defined PY (
  where python >nul 2>nul && python -c "import sys; sys.exit(sys.version_info < (3,10))" >nul 2>nul && set "PY=python"
)
if not defined PY (
  echo.
  echo ThreatWatch needs Python 3.10 or newer, and it isn't installed.
  echo Install it from the Microsoft Store ^(search "Python 3.12"^) or python.org,
  echo then double-click start.bat again.
  echo.
  start "" "https://www.python.org/downloads/windows/"
  pause
  exit /b 1
)

rem --- one-time setup ---
if not exist "backend\.venv\Scripts\python.exe" (
  echo Setting up ^(first run only, takes a minute^)...
  %PY% -m venv backend\.venv || goto :fail
)
backend\.venv\Scripts\python -m pip install --disable-pip-version-check -q -r backend\requirements.txt || goto :fail
backend\.venv\Scripts\python setup_env.py || goto :fail

rem --- run ---
set "PORT=8080"
for /f "tokens=2 delims==" %%p in ('findstr /b "PORT=" .env 2^>nul') do set "PORT=%%p"
echo.
echo ThreatWatch is starting on http://localhost:%PORT%
echo Leave this window open while you use it. Close it to stop ThreatWatch.
echo.
start "" /b cmd /c "timeout /t 4 >nul & start "" http://localhost:%PORT%"
cd backend
.venv\Scripts\python -m uvicorn app.main:app --host 127.0.0.1 --port %PORT%
goto :eof

:fail
echo.
echo Setup failed. Copy the messages above into Claude so it can help.
pause
exit /b 1
