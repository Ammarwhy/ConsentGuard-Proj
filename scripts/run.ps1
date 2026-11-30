# One-command script to launch ConsentGuard
$env:PYTHONPATH = "."
# Creates .env if missing, or replaces one with missing/old/published keys; a valid .env is kept
.\venv\Scripts\python.exe scripts/generate_env.py
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
.\venv\Scripts\python.exe -m uvicorn app.main:Application --host 127.0.0.1 --port 8000 --reload
