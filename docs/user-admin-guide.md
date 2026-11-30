# User and Administrator Guide

Start the app (see the README), open `http://127.0.0.1:8000` and sign in. What you can see and do depends on
your role. The server enforces every permission, so hidden buttons are a convenience, not the protection.

## Operator

**Record consent** (Consent page). Enter the subject identifier, pick the consent document version and the
purpose, and click **Register Active Consent**.
- If the subject already has this exact consent you get "already has active consent" (409).
- If they had consent under an older version, the old one is marked SUPERSEDED and the new one becomes active.

**Withdraw consent** (Consent page). Enter the subject and purpose, confirm the dialog. All further processing for
that purpose is blocked (`R-CONSENT-WITHDRAWN`). If there was nothing to withdraw you are told so (404).

**Submit data** (Submit Data page). Fill in the form and click **Submit to Privacy Pipeline**. The result box shows
the decision, the rule that fired and why. Accepted records show their pseudonym (`SUBJ-...`); the clinical notes
are encrypted and never shown again. An identical resubmission is refused (409).

**Import a file** (Submit Data page). Choose a `.json` file (max 256 KB, 500 rows) shaped like
`fixtures/import_sample.json` and click **Validate & Import**. The table shows every row as ACCEPTED, DENIED (with
the rule), DUPLICATE or INVALID (with the failing fields). Values you submitted are never echoed back.

**Export and report** (Dashboard). Choose a purpose and click **Run Sanitized Export** or **Download CSV Report**.
Expired records are excluded and records in groups smaller than k are suppressed; the panel shows how many and why.

**Decision history** (Dashboard). Every policy decision with time, action, result, severity, rule, reason,
recommended action and who triggered it. Filter by action or result.

## Viewer

Read-only: the Dashboard list of pseudonymized submissions with filters. Export, decision history, consent,
submission and admin pages are refused by the server (403).

## Administrator

Everything an operator can do, plus:

- **Audit Log page:** the last 100 events with their hash. **Verify Log Integrity** recomputes the entire SHA-256
  chain and reports the first broken entry if anything was altered.
- **Thresholds:** set the retention window (days) and the k-anonymity threshold. Each change is confirmed,
  takes effect on the next export, and is logged with the old and new value.
- **Right to erasure:** enter a subject identifier and confirm. All of that subject's submissions are deleted and
  their active consents withdrawn. The audit log records only the pseudonym and counts.
- **Retention purge:** permanently deletes every record older than the retention window.
- **Publish consent version** (Consent page): add a new version ID, title and text. Versions are never edited.

## Accounts and security behaviour

| Situation | What happens |
|---|---|
| 5 wrong passwords for an account | Account locked for 15 minutes (429), event audited |
| More than 10 logins per minute from one address | Further attempts get 429 until the minute passes |
| Session older than 8 hours | You are signed out and must log in again |
| Request from another website (CSRF) | Refused with 403 `ERR_CSRF_001`, event audited |

## Recovery

| Problem | What to do |
|---|---|
| App exits with "configuration error" | Run `python scripts/generate_env.py` to create `.env` with keys |
| Encrypted notes or pseudonyms no longer match after changing keys | Keys must not change for an existing database. Restore the old `.env`, or delete `consentguard.db` and re-seed |
| "Audit verification failed" | Do not modify the database. Note the `BrokenAtLogId`, keep a copy of `consentguard.db` as evidence, and investigate access to the file |
| Locked out during a demo | Wait 15 minutes, or restart from a fresh seed (delete `consentguard.db`, run the seed) |
| Database looks inconsistent after an upgrade | Stop the server, delete `consentguard.db`, run `scripts/seed.py` |
