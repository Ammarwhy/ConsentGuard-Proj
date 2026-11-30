@echo off
REM ConsentGuard One-Click Windows Launcher
set PYTHONPATH=.
REM Creates .env if missing, or replaces one with missing/old/published keys; a valid .env is kept
.\venv\Scripts\python.exe scripts/generate_env.py
if errorlevel 1 (pause & exit /b 1)
echo Starting ConsentGuard Server...
.\venv\Scripts\python.exe -m uvicorn app.main:Application --host 127.0.0.1 --port 8000 --reload
pause
