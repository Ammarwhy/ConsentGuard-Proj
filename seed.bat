@echo off
REM ConsentGuard Database Seeding Script
set PYTHONPATH=.
REM Creates .env if missing, or replaces one with missing/old/published keys; a valid .env is kept
.\venv\Scripts\python.exe scripts/generate_env.py
if errorlevel 1 (pause & exit /b 1)
echo Seeding ConsentGuard Database with initial accounts and sample data...
.\venv\Scripts\python.exe scripts/seed.py
echo.
echo Seeding complete! Accounts ready:
echo - admin / AdminPass123
echo - operator / OperatorPass123
echo - viewer / ViewerPass123
echo.
pause
