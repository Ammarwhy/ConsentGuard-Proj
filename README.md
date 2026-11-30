# ConsentGuard: Privacy-Preserving Research Data Portal

ConsentGuard is a locally runnable research-data portal that enforces informed consent, data minimization,
pseudonymization, field-level encryption and retention on the server, and records every decision in a
tamper-evident audit log. Built with FastAPI and SQLite.

> Work in progress. Full setup and usage documentation will follow.

## Setup (PowerShell)
```powershell
python -m venv venv
.\venv\Scripts\python.exe -m pip install -r requirements.txt

# Create .env with freshly generated secret keys (never commit .env)
.\venv\Scripts\python.exe scripts/generate_env.py
```

All settings come from `.env` (see `.env.example`). The app refuses to start if `FIELD_ENCRYPTION_KEY` or
`PSEUDONYM_KEY` is missing, malformed, or a key that was published in this repository.
