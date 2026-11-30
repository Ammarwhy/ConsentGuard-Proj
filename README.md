# ConsentGuard: Privacy-Preserving Research Data Portal

ConsentGuard is a locally runnable research-data portal that enforces **informed consent, data minimization,
pseudonymization, field-level encryption, retention, and subject requests** on the server, and records every
decision in a tamper-evident audit log. It is built with FastAPI, SQLite, and a pure-Python policy and crypto engine.

| Document | What it covers |
| :--- | :--- |
| [docs/architecture.md](docs/architecture.md) | Layers, data-flow diagram, trust boundaries |
| [docs/threat-model.md](docs/threat-model.md) | Assets, threats, mitigations, and the test that proves each one |
| [docs/test-results.md](docs/test-results.md) | T1–T6 and T-final: input, expected, actual, evidence, pass/fail |
| [docs/user-admin-guide.md](docs/user-admin-guide.md) | How operators, viewers and admins use the system |
| [docs/limitations-ethics.md](docs/limitations-ethics.md) | Known limitations and ethical considerations |
| [docs/demo-script.md](docs/demo-script.md) | 10–15 minute demonstration and recovery steps |

---

## 1. Setup

### Prerequisites
- Python 3.10+ (tested on Python 3.12 and 3.14)
- Windows PowerShell, or any Bash terminal

### First-time setup (PowerShell)
```powershell
python -m venv venv
.\venv\Scripts\python.exe -m pip install -r requirements.txt

# Create .env with freshly generated secret keys (never commit .env)
.\venv\Scripts\python.exe scripts/generate_env.py

# Seed demo users, consent versions, consents and submissions
$env:PYTHONPATH = "."
.\venv\Scripts\python.exe scripts/seed.py
```

### Run
```powershell
$env:PYTHONPATH = "."
.\venv\Scripts\python.exe -m uvicorn app.main:Application --host 127.0.0.1 --port 8000
```
Open `http://127.0.0.1:8000`. On Windows you can also double-click `seed.bat` and then `run.bat`.
Both run `scripts/generate_env.py` first: it creates `.env` if it is missing and keeps a valid one.

### Configuration and secrets
All settings come from `.env` (see `.env.example` for every option). The app **refuses to start** if
`FIELD_ENCRYPTION_KEY` or `PSEUDONYM_KEY` is missing, is not 64 hex characters, or is a key that was published
in this repository (old `.env.example` values or old defaults). No key is hard-coded.
Changing a key later makes existing encrypted notes unreadable and changes every pseudonym, so delete
`consentguard.db` and re-seed if you ever regenerate keys (`python scripts/generate_env.py --force`).

**`.env` copied from the old `.env.example`?** Early versions told you to copy `.env.example` by hand, and it used
names the app never read (`HMAC_PSEUDONYMIZATION_KEY`, `SECRET_KEY`, `DATABASE_URL`, `K_ANONYMITY_THRESHOLD`).
Such a file now stops startup with an explanation. Run `python scripts/generate_env.py` (or `seed.bat`): it moves
the old file to `.env.old` and writes a new `.env`. Then delete `consentguard.db` and run the seed again.

### Upgrading an existing database
The schema is created and upgraded automatically at startup (new columns and indexes are added in place,
and duplicate ACTIVE consents left by older versions are resolved to the newest one).
If anything looks wrong, stop the server, delete `consentguard.db` and run the seed again.

**Database location changed.** Older versions created `consentguard.db` in the folder *above* the repository
(a path bug). It now lives in the repository root (or wherever `DATABASE_PATH` points). To keep old data, move
the old file into the repository folder, or set `DATABASE_PATH` to its location. Data encrypted with the old
hard-coded keys cannot be decrypted with newly generated keys, so for a clean start delete it and re-seed.

---

## 2. Seeded accounts

| Role | Username | Password | Permitted actions (enforced by the server) |
| :--- | :--- | :--- | :--- |
| **Admin** | `admin` | `AdminPass123` | Everything below, plus erase subjects, purge expired data, change thresholds, publish consent versions, read and verify the audit log |
| **Operator** | `operator` | `OperatorPass123` | Record and withdraw consent, submit and import data, sanitized export and CSV report, decision history |
| **Viewer** | `viewer` | `ViewerPass123` | Read-only list of pseudonymized submissions |

Demo passwords are for local evaluation only. Five failed logins lock an account for 15 minutes.

---

## 3. Tests, security scan and evaluation

```powershell
$env:PYTHONPATH = "."
.\venv\Scripts\python.exe -m pytest -q tests/          # 62 tests, each on its own temporary database
.\venv\Scripts\bandit.exe -r app/                       # static security scan
.\venv\Scripts\pip-audit.exe -r requirements.txt        # known-vulnerable dependencies
.\venv\Scripts\python.exe scripts/run_eval.py --save    # coverage, FP/FN, latency -> docs/evidence/eval_results.json
```
Tests never touch `consentguard.db`.

| Test file | Covers |
| :--- | :--- |
| `tests/test_engine.py` | Policy rules, crypto, audit chain (unit level) |
| `tests/test_api.py` | T1–T6 and T-final through the HTTP API |
| `tests/test_regressions.py` | One test per bug fixed (see `BUG_LIST.md` IDs: C1–C3, H1–H6, M1–M10, L4, L6) |
| `tests/test_workflows.py` | Import file results, threshold change traceability, access control on every protected endpoint and page |
| `tests/test_review_fixes.py` | Code-review findings R1–R8: body size limits, consent/withdrawal race, legacy consents, parallel login guesses, duplicate window, re-seeding |

---

## 4. Policy rules (security engine, `app/engine/rules.py`)

| Rule | Result | Meaning |
| :--- | :--- | :--- |
| `R-CONSENT-VALID` | ALLOW | Active consent for this purpose and version |
| `R-CONSENT-WITHDRAWN` | DENY | Subject withdrew consent (T1) |
| `R-PURPOSE-MISMATCH` | DENY | Consent exists, but for a different purpose (T2) |
| `R-VERSION-MISMATCH` | DENY | Consent is for a different consent-document version (FR-1) |
| `R-NO-CONSENT` | DENY | No consent for this purpose |
| `R-ROLE-DENIED` | DENY | Role lacks the permission (T3) |
| `R-RETENTION-EXPIRED` | DENY | Record older than the retention window; excluded from exports (T4) |
| `R-REID-RISK` | FLAG | Some quasi-identifier groups are smaller than k; those records are suppressed (T5) |
| `R-REID-SAFE` | ALLOW | Every exported group has at least k records |

Every decision is stored with its rule, reason, evidence, thresholds and engine version, and is shown with a
severity and recommended action in the dashboard's **Decision History**.

---

## 5. API overview

All state-changing requests need the `X-CSRF-Token` header (the UI sends it automatically). Errors are JSON
with a stable `ErrorCode` and never include stack traces or the submitted values.

| Method & path | Permission | Purpose |
| :--- | :--- | :--- |
| `POST /api/auth/login`, `POST /api/auth/logout` | – | Sessions (rate limited, lockout) |
| `GET /api/consent/versions`, `POST /api/consent/versions` | VIEW / CONFIG | List / publish consent document versions |
| `POST /api/consent/agree`, `POST /api/consent/withdraw` | CONSENT | Record (supersedes older versions) / withdraw consent |
| `POST /api/submissions/submit` | SUBMIT | One submission through the privacy pipeline |
| `POST /api/submissions/import` | SUBMIT | JSON file import (type, size, structure and row validation) |
| `GET /api/submissions/list` | VIEW | Pseudonymized submissions |
| `GET /api/submissions/export`, `GET /api/submissions/export.csv` | EXPORT | Sanitized export / downloadable report |
| `GET /api/decisions` | HISTORY | Decision history with severity and recommended action |
| `POST /api/subjects/erase` | DELETE | Right to erasure (requires `"Confirm": true`) |
| `POST /api/retention/purge` | DELETE | Delete records past the retention window (requires `"Confirm": true`) |
| `GET /api/audit/logs`, `POST /api/audit/verify` | AUDIT | Audit trail and hash-chain verification |
| `GET /api/config`, `POST /api/config/update` | CONFIG | Retention days and k threshold (changes audited with old and new values) |

---

## 6. Demo walkthrough (short version)

See [docs/demo-script.md](docs/demo-script.md) for the full timed script.

1. **Normal workflow:** log in as `operator`, submit for `subject-001` / `survey-analysis` / `v1.0`. Accepted, pseudonymized (`SUBJ-...`), notes encrypted with AES-256-GCM.
2. **T1 withdrawn consent:** submit for `subject-002`. Denied with `R-CONSENT-WITHDRAWN`.
3. **T2 purpose mismatch:** submit for `subject-001` with purpose `clinical-observation`. Denied with `R-PURPOSE-MISMATCH`.
4. **FR-1 versioning:** submit for `subject-001` with version `v2.0`. Denied with `R-VERSION-MISMATCH`. Re-consent under `v2.0` on the Consent page; the old consent becomes SUPERSEDED.
5. **Import:** on Submit Data, import `fixtures/import_sample.json`. Per-row results: accepted, denied, duplicate, invalid.
6. **T3 unauthorized export:** log in as `viewer` and call `/api/submissions/export?Purpose=survey-analysis`. Generic `403`, attempt logged.
7. **T4/T5 export:** as `operator`, export `clinical-observation` (expired record excluded) and `survey-analysis` (k-anonymity check). Download the CSV report.
8. **Threshold change:** as `admin`, set k to 10 on the Audit page, export again. The group is suppressed (FLAG), and both the new result and the config change are traceable.
9. **FR-6 delete:** as `admin`, erase `subject-005`, then run the retention purge.
10. **T6 audit:** as `admin`, click **Verify Log Integrity**. The SHA-256 hash chain verifies; SQLite triggers block any UPDATE or DELETE on the audit table.
