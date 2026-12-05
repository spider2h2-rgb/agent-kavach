@echo off
setlocal
cd /d "%~dp0"
set DJANGO_DEBUG=true

if not exist "venv\Scripts\python.exe" (
    echo [AgentGuard] Creating virtual environment...
    python -m venv venv
    if errorlevel 1 (
        echo [AgentGuard] Failed to create venv. Make sure Python 3.11+ is installed.
        pause
        exit /b 1
    )
    echo [AgentGuard] Installing dependencies...
    venv\Scripts\python.exe -m pip install -e ".[django]"
    if errorlevel 1 (
        echo [AgentGuard] Dependency install failed.
        pause
        exit /b 1
    )
)

echo [AgentGuard] Initializing database and local console...
venv\Scripts\python.exe manage.py bootstrap_local
if errorlevel 1 (
    echo [AgentGuard] Bootstrap failed.
    pause
    exit /b 1
)

echo.
echo [AgentGuard] Starting server at http://127.0.0.1:8000/home/
echo [AgentGuard] Press Ctrl+C in this window to stop AgentGuard.
echo.

start /b "" cmd /c "timeout /t 2 /nobreak >nul && start http://127.0.0.1:8000/home/"
venv\Scripts\python.exe manage.py runserver 127.0.0.1:8000
if errorlevel 1 (
    pause
)
