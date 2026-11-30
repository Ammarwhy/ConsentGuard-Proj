# Demonstration Script (about 12 minutes)

Covers the proposal's illustrative example and every mandatory case. Each step says what to click, what the
audience should see, and which requirement it shows.

## Before the demo (2 minutes, off-screen)

```powershell
Remove-Item consentguard.db* -ErrorAction SilentlyContinue   # start from a clean, seeded database
$env:PYTHONPATH = "."
.\venv\Scripts\python.exe scripts/seed.py
.\venv\Scripts\python.exe -m uvicorn app.main:Application --host 127.0.0.1 --port 8000
```
Open `http://127.0.0.1:8000` and have `fixtures/import_sample.json` ready to upload.

## Script

| Time | Who | Steps | What to point out | Covers |
|---|---|---|---|---|
| 0:00 | – | Home page | The seven controls; architecture diagram from `docs/architecture.md` | Overview |
| 1:00 | operator | Log in. Submit Data: `subject-001`, survey-analysis, v1.0, normal values | Accepted, pseudonym `SUBJ-...`, rule `R-CONSENT-VALID`; notes encrypted | FR-2, FR-3, FR-4 |
| 2:00 | operator | Same form, subject `subject-002` | Denied, `R-CONSENT-WITHDRAWN`, with the withdrawal date | T1 |
| 2:30 | operator | `subject-001` with purpose clinical-observation | Denied, `R-PURPOSE-MISMATCH` | T2 |
| 3:00 | operator | `subject-001`, survey-analysis, version v2.0 | Denied, `R-VERSION-MISMATCH` | FR-1 |
| 3:30 | operator | Consent page: `subject-001`, v2.0, survey-analysis. Then resubmit with v2.0 | "replaces version v1.0, now SUPERSEDED"; submission accepted | FR-1 |
| 4:30 | operator | Submit the exact same form again | 409 duplicate | T-final repeated submission |
| 5:00 | operator | Import `fixtures/import_sample.json` | Four rows: ACCEPTED, DENIED (rule), DUPLICATE, INVALID (fields, value not echoed) | FR-2, T-final malformed input |
| 6:00 | operator | Dashboard: export clinical-observation, then survey-analysis; download the CSV | Expired record excluded (T4); k-anonymity verdict and suppressed count (T5); decision history rows | T4, T5, FR-6 |
| 7:30 | viewer | Log out, log in as viewer. Dashboard shows the list only. In the browser, open `/api/submissions/export?Purpose=survey-analysis` | Generic `403 Forbidden`, no data | T3, FR-5 |
| 8:30 | admin | Log in as admin. Audit page: change k from 3 to 10 (confirm). Earlier steps grew the (30, 10001, M) group to 6 records, so 10 is needed to trip it. Back to Dashboard, export survey-analysis | Result changes to FLAG with records suppressed; decision history shows k=10 and k=3; audit log shows the config change with old and new values | Illustrative example |
| 10:00 | admin | Audit page: erase `subject-005` (confirm), then Purge Records Past Retention Window (confirm) | Counts of deleted records; audit entries with pseudonym only | FR-6 |
| 11:00 | admin | Click **Verify Log Integrity** | Chain intact across all events; explain hash chain and triggers | T6, FR-7 |
| 11:30 | – | Terminal: `pytest -q tests/` and `python scripts/run_eval.py` | 62 passed; coverage; FP/FN; latency; chain valid | Evidence |

## Optional security extras (if time allows)

- Wrong password five times for `operator`, then the right one: 429 locked (lockout).
- Show `.env.example` and that `config.py` has no keys; start the app with `.env` renamed: it refuses to start.

## Recovery during the demo

| Problem | Fix |
|---|---|
| Account locked | Log in with a different demo account, or restart from a fresh seed |
| Data from a previous rehearsal gets in the way | Stop the server, delete `consentguard.db*`, run the seed, start again |
| App refuses to start | `python scripts/generate_env.py` (creates `.env`) |
| Port 8000 busy | Add `--port 8001` and open that port |
