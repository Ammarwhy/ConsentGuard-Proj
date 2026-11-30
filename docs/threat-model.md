# Threat Model

Method: STRIDE over the data-flow diagram in [architecture.md](architecture.md). Each threat lists the
mitigation in the code and the automated test that proves it. Test names refer to files in `tests/`.

## Assets

| Asset | Why it matters |
|---|---|
| Clinical notes | Sensitive health data; must be unreadable at rest |
| Subject identity | Linking research data to a person breaks the study's privacy promise |
| Consent records | Legal basis for every processing step |
| Audit log | Evidence for reviewers; must be complete and tamper-evident |
| Credentials, sessions, keys | Control over everything above |

## Entry points (untrusted input)

Login form, every JSON API body and query parameter, the import file upload, session and CSRF cookies,
and the `.env` configuration file.

## Threats and mitigations

| # | STRIDE | Threat | Mitigation | Evidence (test) |
|---|---|---|---|---|
| 1 | Spoofing | Password guessing / credential stuffing | Argon2id hashes; per-IP rate limit on login (10/min); account lockout after 5 attempts for 15 min, counted atomically before the password check so parallel guesses cannot exceed it; same timing for unknown users | `test_regressions.py::test_H3_RepeatedFailedLoginsLockTheAccount`, `test_review_fixes.py::test_R4_ParallelGuessesStopAtTheLockoutThreshold` |
| 2 | Spoofing | Session theft or reuse | 256-bit random server-side sessions, HttpOnly + SameSite=Strict cookies, 8-hour expiry with matching cookie `max_age`, expired sessions purged | `test_regressions.py::test_H2_*`, `test_workflows.py::test_EveryProtectedEndpointRejectsAnonymousAndUnderprivilegedUsers` |
| 3 | Tampering | Cross-site request forgery against state-changing endpoints | Double-submit CSRF token checked on every POST (constant-time compare); failures audited | `test_regressions.py::test_H2_PostWithoutValidCsrfTokenIsRejected` |
| 4 | Tampering | SQL injection through any field | Parameterized queries only; fixed query text in decision filters; strict schemas and enums | `test_regressions.py::test_M4_ExportRejectsUnknownPurpose`; bandit scan clean |
| 5 | Tampering | Stored XSS (e.g. markup in a username shown to the admin) | Safe-character patterns on identifiers and ZIP; every value rendered with `EscapeHtml` | `test_regressions.py::test_C2_*`, `test_M5_ZipCodeWithMarkupIsRejected` |
| 6 | Repudiation | User denies an action, or an insider edits the log | Every login, consent, submission, decision, export, erasure, config change and denial is audited; SHA-256 hash chain; SQLite triggers block UPDATE/DELETE; atomic chain writes (`BEGIN IMMEDIATE`) | `test_engine.py::test_AuditLogChainIntegrityAndTamperDetection`, `test_regressions.py::test_C3_ConcurrentAuditWritesKeepTheChainValid` |
| 7 | Information disclosure | Unauthorized export or viewing of data | Server-side permission table (`rules.RolePermissions`) on every route; generic 403; attempts audited | `test_api.py::test_T3_UnauthorizedExportByViewerBlocked`, `test_workflows.py::test_EveryProtectedEndpointRejectsAnonymousAndUnderprivilegedUsers` |
| 8 | Information disclosure | Database file stolen | Clinical notes encrypted with AES-256-GCM; subject IDs stored only as HMAC pseudonyms in submissions; keys outside the database and outside git | `test_engine.py::test_FieldEncryptionAndDecryption`, `test_DeterministicPseudonymGeneration` |
| 9 | Information disclosure | Re-identification from exported quasi-identifiers | k-anonymity review on (Age, ZIP, Gender); groups smaller than k suppressed; retention filter | `test_regressions.py::test_H5_ExportSuppressesRecordsThatFailKAnonymity`, `test_workflows.py::test_ThresholdChangeIsTraceableAndChangesTheExportResult` |
| 10 | Information disclosure | Secrets in source code or responses | No key defaults; app refuses to start without valid keys; stack traces and submitted values never returned | `test_regressions.py::test_H4_*`, `test_workflows.py::test_TFinal_SafeFailureHidesInternalDetails`, `test_TFinal_OversizedFieldIsRejectedWithoutEchoingIt` |
| 11 | Denial of service | Oversized or malformed uploads and request bodies | Body-size middleware refuses oversized requests before parsing (from Content-Length, or while streaming chunked bodies): 64 KB for API calls, 256 KB for imports; then type, structure and row-count checks | `test_review_fixes.py::test_R1_*`, `test_regressions.py::test_H6_ImportRejectsWrongTypeOversizedAndMalformedFiles` |
| 12 | Denial of service | One bad request locking the database | `DbSession` always closes connections and rolls back; unknown consent versions rejected before insert | `test_regressions.py::test_C1_InvalidConsentVersionIsRejectedAndDoesNotLockDatabase` |
| 13 | Elevation of privilege | Operator or viewer performing admin actions (erase, purge, config) | `RequirePermission("DELETE" / "CONFIG" / "AUDIT")`; high-impact actions need `Confirm: true` | `test_regressions.py::test_H1_AdminCanEraseASubject`, `test_H1_EraseRequiresConfirmation` |
| 14 | Tampering (privacy) | Processing without valid consent (withdrawn, wrong purpose, outdated version), including a withdrawal racing a submission | Consent engine checks purpose and exact version; re-consent supersedes the old version; consent check and insert run in one locked transaction | `test_api.py::test_T1_*`, `test_T2_*`, `test_regressions.py::test_M2_ReconsentUnderNewVersionSupersedesOldVersion`, `test_review_fixes.py::test_R2_SubmissionWaitsForAConcurrentWithdrawal` |

## Residual risks

See [limitations-ethics.md](limitations-ethics.md). The main ones: HTTPS is not enabled for local use
(cookies are `secure=False`), the key is held by the server process, demo passwords are public, and account
lockout can be triggered by someone who knows a username.
