# Architecture

ConsentGuard follows the five-layer design required by the proposal. Security logic lives in the engine and
service layers on the server. The browser only displays results; it never decides anything.

## 1. Layers

| # | Layer | Code | Responsibility |
|---|---|---|---|
| 1 | Browser interface | `app/ui/templates/*.html`, `app/ui/static/style.css` | Forms, dashboard, decision history, audit view. Escapes all server data (`EscapeHtml`) and sends the CSRF header (`ApiFetch`). |
| 2 | API / service layer | `app/api/routes.py`, `app/api/dependencies.py`, `app/api/schemas.py`, `app/api/ratelimit.py`, `app/services/*` | Authentication, authorization (`RequirePermission`), CSRF, rate limits, input validation (pydantic, `extra="forbid"`), workflows (submit, import, export, erase, purge), safe errors with stable `ErrorCode`s. |
| 3 | Security engine | `app/engine/rules.py`, `app/engine/crypto.py` | Pure, independently tested functions: consent / purpose / version rules, retention, k-anonymity, role permissions, AES-256-GCM, HMAC-SHA256 pseudonyms, content fingerprints. Every verdict carries rule name, reason, evidence and engine version. |
| 4 | Repository | `app/repo/database.py`, `auth.py`, `audit.py`, `decisions.py`, `settings.py` | SQLite access through `DbSession` (always closes, rolls back on error), parameterized SQL only, append-only hash-chained audit log, policy decision records. |
| 5 | Test fixtures | `fixtures/*.json`, `scripts/seed.py`, `tests/` | Safe synthetic subjects and import batches; each test module runs on its own temporary database. |

```mermaid
flowchart TB
    subgraph L1["1 Browser interface"]
        UI["Jinja templates + JS<br/>EscapeHtml, ApiFetch (CSRF header)"]
    end
    subgraph L2["2 API / service layer"]
        Routes["routes.py<br/>schemas + RequirePermission + RequireCsrf + rate limits"]
        Services["services/<br/>submissions, imports, exports, erasure"]
    end
    subgraph L3["3 Security engine"]
        Rules["rules.py<br/>consent, purpose, version, retention,<br/>k-anonymity, permissions"]
        Crypto["crypto.py<br/>AES-256-GCM, HMAC-SHA256"]
    end
    subgraph L4["4 Repository"]
        Repo["DbSession + parameterized SQL"]
        DB[("SQLite<br/>Users, Sessions, LoginAttempts,<br/>ConsentVersions, Consents, Submissions,<br/>PolicyDecisions, AuditLog, SystemSettings")]
    end
    subgraph L5["5 Fixtures and tests"]
        Fixtures["fixtures/, seed.py, tests/"]
    end
    UI -- "JSON over HTTP (session cookie + X-CSRF-Token)" --> Routes
    Routes --> Services
    Services --> Rules
    Services --> Crypto
    Services --> Repo
    Routes --> Repo
    Repo --> DB
    Fixtures -. seeds / exercises .-> Routes
```

## 2. Data flow and trust boundaries

```mermaid
flowchart LR
    Browser["Browser<br/>(untrusted)"]
    File["Uploaded JSON file<br/>(untrusted)"]

    subgraph Server["ConsentGuard server (trusted)"]
        direction TB
        Edge["TB1: API edge<br/>rate limit -> CSRF -> session -> permission -> schema validation"]
        Pipeline["Submission pipeline<br/>1 consent + version check<br/>2 pseudonymise (HMAC)<br/>3 duplicate fingerprint<br/>4 encrypt notes (AES-GCM)"]
        Export["Export pipeline<br/>retention filter -> k-anonymity<br/>-> suppress small groups"]
        Audit["Audit writer<br/>BEGIN IMMEDIATE + SHA-256 chain"]
    end

    subgraph Storage["TB2: data at rest"]
        DB[("consentguard.db")]
        Env[".env keys<br/>(never in git)"]
    end

    Browser -- "login, consent, submit" --> Edge
    File -- "import (type, size, structure, rows checked)" --> Edge
    Edge --> Pipeline --> DB
    Edge --> Export
    DB --> Export -- "sanitized JSON / CSV only" --> Browser
    Pipeline --> Audit
    Export --> Audit
    Edge -- "denials, CSRF failures, lockouts" --> Audit
    Audit --> DB
    Env -. "loaded at startup, validated" .-> Pipeline
```

**Trust boundary TB1 (API edge).** Everything from the browser or an uploaded file is untrusted. Requests pass,
in order: rate limit, CSRF check (state-changing methods), session lookup, permission check against the engine's
role table, then schema validation. Only validated, normalized data reaches the pipelines.

**Trust boundary TB2 (data at rest).** The database holds pseudonyms (never raw subject IDs in submissions),
encrypted clinical notes, Argon2id password hashes, and the hash-chained audit log. Keys live only in `.env`
(git-ignored); the app refuses to start without valid keys.

## 3. Data model (main tables)

| Table | Key fields | Notes |
|---|---|---|
| `Users` | Username, PasswordHash (Argon2id), Role | Admin / Operator / Viewer |
| `Sessions` | SessionId (random 256-bit), ExpiresAt | Server-side; expired rows purged at login |
| `LoginAttempts` | Username, FailedCount, LockedUntil | Lockout after 5 failures for 15 minutes |
| `ConsentVersions` | VersionId, Title, ContentText | Published by admin, never edited |
| `Consents` | SubjectId, ConsentVersion, Purpose, Status | ACTIVE / WITHDRAWN / SUPERSEDED |
| `Submissions` | PseudonymId, Age, ZipCode, Gender, EncryptedPayload, PayloadNonce, ContentHash | Unique ContentHash blocks duplicates |
| `PolicyDecisions` | ActionType, Decision, RuleName, Reason, EvidenceJson, EngineVersion, ActorUsername | Reproducible verdicts with thresholds |
| `AuditLog` | Actor, ActionType, Decision, DetailsJson, PreviousHash, CurrentHash | Triggers block UPDATE and DELETE |
| `SystemSettings` | RetentionDays, KThreshold | Changes audited with old and new values |

## 4. Decision / result schema

Every engine verdict has the same shape, and is stored in `PolicyDecisions`:

```json
{
  "Decision": "ALLOW | DENY | FLAG",
  "RuleName": "R-VERSION-MISMATCH",
  "Reason": "Subject consented under version 'v1.0', but submission specified version 'v2.0'. Re-consent required for updated terms.",
  "Evidence": {"Purpose": "survey-analysis", "ConsentedVersion": "v1.0", "RequestedVersion": "v2.0"},
  "EngineVersion": "1.0.0"
}
```
The decision-history API adds `Severity` (DENY = HIGH, FLAG = MEDIUM, ALLOW = INFO) and `RecommendedAction`.

## 5. Audit event format

`SHA256(PreviousHash | Timestamp | ActorUsername | ActorRole | ActionType | Decision | DetailsJson)`, where
`DetailsJson` is sorted-key JSON with secrets redacted and only pseudonyms (never raw subject IDs). The first entry
chains from a fixed genesis value. `POST /api/audit/verify` recomputes the whole chain.
