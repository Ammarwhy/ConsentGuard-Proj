# Test Plan and Results

**How to reproduce:** `python -m pytest -q tests/` and `python scripts/run_eval.py --save`.
Each test module runs on its own temporary, freshly seeded database.

**Latest run:** 62 passed, 0 failed (pass rate 100%; the acceptance criterion is at least 80%).
Line coverage of `app/`: 94% (`--cov=app`). Measured values are saved in [evidence/eval_results.json](evidence/eval_results.json).

Seeded data used below: `subject-001` has active `v1.0` consent for `survey-analysis`; `subject-002` withdrew it;
`subject-003` has a `clinical-observation` record dated 400 days ago; `subject-001/004/005` share
Age 30, ZIP 10001, Gender M (one group of 3).

## Mandatory evaluation cases

| Case | Input | Expected result | Actual result | Evidence | Status |
|---|---|---|---|---|---|
| **T1** Withdrawn consent | Operator submits for `subject-002`, `survey-analysis`, `v1.0` | 403, rule `R-CONSENT-WITHDRAWN`, audit `SUBMISSION_BLOCKED`, nothing stored | 403 `ERR_POLICY_001`, `R-CONSENT-WITHDRAWN` | `test_api.py::test_T1_WithdrawnConsentBlocksSubmission`, `test_engine.py::test_T1_WithdrawnConsentBlocksProcessing` | PASS |
| T1 (re-consent) | Withdrawn then re-consented subject submits | Allowed | `ALLOW`, `R-CONSENT-VALID` | `test_engine.py::test_T1_ReconsentAfterWithdrawalIsAllowed` | PASS |
| **T2** Purpose mismatch | Submit for `subject-001` with `clinical-observation` | 403, `R-PURPOSE-MISMATCH` | 403, `R-PURPOSE-MISMATCH` | `test_api.py::test_T2_PurposeMismatchBlocksSubmission` | PASS |
| T2 / FR-1 version mismatch | Submit for `subject-001` with `v2.0` | 403, `R-VERSION-MISMATCH` | 403, `R-VERSION-MISMATCH` | `test_api.py::test_T1_VersionMismatchBlocksSubmission` | PASS |
| **T3** Unauthorized export | `viewer` calls `GET /api/submissions/export?Purpose=survey-analysis` | Generic 403 `ERR_PERM_002`, no data, attempt audited | 403 `ERR_PERM_002`, no `SanitizedData` in body | `test_api.py::test_T3_UnauthorizedExportByViewerBlocked`, `test_workflows.py::test_EveryProtectedEndpointRejectsAnonymousAndUnderprivilegedUsers` | PASS |
| **T4** Retention expiry | Operator exports `clinical-observation` (record 400 days old, limit 90) | Record excluded and counted; admin purge deletes it | `ExpiredRecordsExcluded >= 1`; purge removes it, later export excludes 0 | `test_api.py::test_T4_RetentionExpiryHandledInExport`, `test_regressions.py::test_H1_RetentionPurgeDeletesExpiredRecords` | PASS |
| **T5** Re-identification review | Add a record with unique (77, 20002, F), export `survey-analysis` | `FLAG`, `R-REID-RISK`, unique record suppressed | `FLAG`, `SuppressedCount >= 1`, record absent | `test_regressions.py::test_H5_ExportSuppressesRecordsThatFailKAnonymity` | PASS |
| T5 (threshold change) | Admin changes k from 3 to 4, same export again | Before `ALLOW` (3 released); after `FLAG` (3 suppressed); both decisions and the config change traceable | As expected; history shows k=4 then k=3; audit shows `{"From": "3", "To": 4}` | `test_workflows.py::test_ThresholdChangeIsTraceableAndChangesTheExportResult` | PASS |
| **T6** Audit coverage | Run all flows, then `POST /api/audit/verify` | Every action audited, chain valid | `IsValid: true` | `test_api.py::test_T6_AuditCoverageAndChainIntegrity`, `test_engine.py::test_AuditLogChainIntegrityAndTamperDetection` | PASS |
| T6 (tampering) | `UPDATE AuditLog ...` directly in SQLite | Blocked by trigger | `sqlite3.IntegrityError` raised | `test_engine.py::test_AuditLogChainIntegrityAndTamperDetection` | PASS |
| T6 (concurrency) | 8 threads write 200 audit events at once | Chain stays valid, no errors | 200 entries, `IsValid: true` | `test_regressions.py::test_C3_ConcurrentAuditWritesKeepTheChainValid` | PASS |

## T-final

| Check | Input | Expected | Actual | Evidence | Status |
|---|---|---|---|---|---|
| Malformed input | Extra field `ExtraUnauthorizedField` | 422 | 422 | `test_api.py::test_TFinal_DataMinimizationRejectsExtraFields` | PASS |
| Malformed input | ZIP `<b>x</b>`; username with HTML | 422 | 422 | `test_regressions.py::test_M5_*`, `test_C2_LoginUsernameWithHtmlIsRejected` | PASS |
| Oversized input | `ClinicalNotes` of 1001 characters | 422 `ERR_VALIDATION`, value not echoed | As expected | `test_workflows.py::test_TFinal_OversizedFieldIsRejectedWithoutEchoingIt` | PASS |
| Oversized / malformed file | 300 KB file; `.csv`; invalid JSON | 413; 400; 400 | 413; 400; 400 | `test_regressions.py::test_H6_ImportRejectsWrongTypeOversizedAndMalformedFiles` | PASS |
| Unauthorized page access | Anonymous / viewer / operator open `/consent`, `/submit`, `/audit` | Redirect to login / 403 page; nav shows only permitted links | As expected | `test_workflows.py::test_PagesFollowThePermissionTable` | PASS |
| Unauthorized request | Anonymous and viewer calls to protected endpoints; forged CSRF token | 401 / 403 / 403 `ERR_CSRF_001` | As expected | `test_workflows.py::test_EveryProtectedEndpointRejectsAnonymousAndUnderprivilegedUsers`, `test_regressions.py::test_H2_*` | PASS |
| Repeated submission | Same payload twice | Second is 409 `ERR_DUPLICATE_SUBMISSION` | 409 | `test_regressions.py::test_M1_DuplicateSubmissionIsRejected` | PASS |
| Repeated observation after the window | Same values a week later | Accepted (only identical submissions within 24 h are duplicates) | 200 | `test_review_fixes.py::test_R5_SameValuesAfterTheDuplicateWindowAreAccepted` | PASS |
| Oversized request body | 2 MB upload; 256 KB chunked body with no length | 413 `ERR_BODY_TOO_LARGE` before parsing | 413 | `test_review_fixes.py::test_R1_*` | PASS |
| Concurrency: withdrawal during submission | Withdrawal holds the lock while a submission arrives | Submission denied `R-CONSENT-WITHDRAWN` | 403 | `test_review_fixes.py::test_R2_SubmissionWaitsForAConcurrentWithdrawal` | PASS |
| Concurrency: parallel password guesses | 10 simultaneous wrong logins | Exactly 5 checked (401), 5 refused (429) | 5 × 401, 5 × 429 | `test_review_fixes.py::test_R4_ParallelGuessesStopAtTheLockoutThreshold` | PASS |
| Repeated consent | Same consent twice | 409 `ERR_CONSENT_EXISTS` | 409 | `test_regressions.py::test_M2_SecondActiveConsentForSameVersionIsRejected` | PASS |
| Brute force | 6 wrong passwords | 6th is 429 `ERR_AUTH_LOCKED` | 429 | `test_regressions.py::test_H3_RepeatedFailedLoginsLockTheAccount` | PASS |
| Safe failure | Database layer raises an internal error | 500 `ERR_INTERNAL_500`, no stack trace or paths | As expected | `test_workflows.py::test_TFinal_SafeFailureHidesInternalDetails` | PASS |
| Safe failure | Unknown consent version, then another write | 400, then the next write succeeds (no lock) | 400 then 200 | `test_regressions.py::test_C1_InvalidConsentVersionIsRejectedAndDoesNotLockDatabase` | PASS |
| Recovery after restart | Submit, restart the app on the same database | Data present, chain valid, duplicate guard still active | As expected | `test_workflows.py::test_TFinal_DataAndAuditChainSurviveARestart` | PASS |

## Functional requirements coverage

| FR | Demonstrated by |
|---|---|
| FR-1 Consent versioning | `test_regressions.py::test_M2_*`, `test_M6_*`, `test_engine.py::test_FR1_*`, `test_api.py::test_T1_VersionMismatchBlocksSubmission` |
| FR-2 Minimal forms | `test_api.py::test_TFinal_DataMinimizationRejectsExtraFields`, `test_workflows.py::test_DemoImportFileProducesDocumentedResults` |
| FR-3 Pseudonymous IDs | `test_engine.py::test_DeterministicPseudonymGeneration`, `test_regressions.py::test_H1_AdminCanEraseASubject` |
| FR-4 Field-level encryption | `test_engine.py::test_FieldEncryptionAndDecryption` |
| FR-5 Access roles | `test_workflows.py::test_EveryProtectedEndpointRejectsAnonymousAndUnderprivilegedUsers`, `test_api.py::test_T3_*` |
| FR-6 Export/delete workflow | `test_regressions.py::test_H1_*`, `test_H5_*`, `test_M10_*`, `test_api.py::test_T4_*` |
| FR-7 Audit log | `test_api.py::test_T6_*`, `test_regressions.py::test_C3_*`, `test_engine.py::test_AuditLogChainIntegrityAndTamperDetection` |

## Rule-engine measures (from `scripts/run_eval.py`)

| Measure | Value |
|---|---|
| Labelled cases (violations + allowed, including boundary cases) | 21 |
| True positives / false positives / false negatives / true negatives | 12 / 0 / 0 / 9 |
| Precision / recall | 1.0 / 1.0 |
| Engine decision latency (4 rules) p50 / p95 | about 0.01 ms / 0.01 ms |
| API latency p50 / p95 (submit, accepted) | about 23 ms / 25 ms |
| API latency p50 / p95 (export) | about 24 ms / 27 ms |

Exact values for the latest run are in [evidence/eval_results.json](evidence/eval_results.json). Latency depends on
the machine. The labelled cases are hand-written to the rules, so a perfect score shows the rules behave as
specified on those cases; it does not measure behaviour on real-world data (see limitations).

## Static and dependency scans

| Tool | Command | Result |
|---|---|---|
| bandit | `bandit -r app/` | No issues |
| pip-audit | `pip-audit -r requirements.txt` | No known vulnerabilities |
