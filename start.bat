@echo off
setlocal EnableExtensions
cd /d "%~dp0"
title Email Intelligence Engine

echo ============================================================
echo   Email Intelligence Engine - Local Server
echo ============================================================
echo.

where python >nul 2>nul
if errorlevel 1 (
  echo [ERROR] Python was not found in PATH.
  echo         Install Python 3.10 or newer from https://www.python.org/downloads/
  echo         and tick "Add python.exe to PATH" during installation.
  pause
  exit /b 1
)

if not exist ".venv\Scripts\python.exe" (
  echo [1/4] Creating virtual environment in .venv ...
  python -m venv .venv
  if errorlevel 1 (
    echo [ERROR] Could not create the virtual environment.
    pause
    exit /b 1
  )
) else (
  echo [1/4] Virtual environment found.
)

echo [2/4] Installing / verifying Python dependencies ...
".venv\Scripts\python.exe" -m pip install --disable-pip-version-check --no-input -q -r requirements.txt
if errorlevel 1 (
  echo [ERROR] Dependency installation failed. Check your internet connection and try again.
  pause
  exit /b 1
)

echo [3/4] Verifying Playwright Chromium browser ...
".venv\Scripts\python.exe" -m playwright install chromium >nul 2>nul
if errorlevel 1 (
  echo [WARN] Playwright Chromium could not be installed/verified right now.
  echo        Deep crawling may be limited until "playwright install chromium" succeeds.
)

if not exist ".env" (
  if exist ".env.example" (
    copy /y ".env.example" ".env" >nul
    echo [INFO] Created .env from .env.example. Add your free GEMINI_API_KEY there for AI features.
  )
)

echo [4/4] Starting server ... (Press Ctrl+C to stop)
echo.
".venv\Scripts\python.exe" run.py
set "EXIT_CODE=%ERRORLEVEL%"

if not "%EXIT_CODE%"=="0" (
  echo.
  echo [ERROR] Server exited with code %EXIT_CODE%.
  echo         Make sure MongoDB is running locally on mongodb://localhost:27017
  echo         and port 8000 is free. Details are printed above.
  pause
)

endlocal & exit /b %EXIT_CODE%
