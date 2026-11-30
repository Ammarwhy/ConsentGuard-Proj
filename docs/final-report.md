# ConsentGuard: Final Report (DRAFT)

> **Draft for the team to review and rewrite.** It summarises and links the detailed documents. Every member
> should be able to explain each section in the viva, so check every claim against the code and evidence.
> Add the team member names, contributions and dates before submission.

**Proposal 42 · Class 3, Group 10 · Domain: Application Security and Privacy**

## 1. Problem

Research teams collect sensitive participant data but need a small, understandable system that proves each use of
that data was allowed. ConsentGuard accepts research submissions only when the participant has active consent for
the exact purpose and consent-document version, protects what it stores, releases only sanitized exports, honours
withdrawal and erasure, and keeps a verifiable record of every decision.

## 2. Approved functional requirements

| FR | Implementation | Evidence |
|---|---|---|
| FR-1 Consent versioning | Versioned consent documents; consent per subject, purpose and version; re-consent supersedes; `R-VERSION-MISMATCH` | [test-results.md](test-results.md#functional-requirements-coverage) |
| FR-2 Minimal forms | Strict schemas (`extra="forbid"`, patterns, enums, lengths) for forms and every imported row | same |
| FR-3 Pseudonymous IDs | HMAC-SHA256 pseudonyms; raw IDs never stored with submissions or in logs | same |
| FR-4 Field-level encryption | AES-256-GCM for clinical notes, random nonce per record, keys only in `.env` | same |
| FR-5 Access roles | Admin / Operator / Viewer; one permission table in the engine; enforced on every route | same |
| FR-6 Export/delete workflow | Retention filter, k-anonymity suppression, JSON and CSV report; subject erasure; retention purge | same |
| FR-7 Audit log | SHA-256 hash chain, append-only triggers, atomic writes, verification endpoint | same |

## 3. Architecture

Five layers: browser interface, API/service layer, security engine, repository, fixtures. See
[architecture.md](architecture.md) for the layer diagram, data-flow diagram with trust boundaries, data model,
decision schema and audit-event format.

## 4. Threats and security controls

Fourteen STRIDE threats are mapped to mitigations and to the test proving each one in
[threat-model.md](threat-model.md). Controls in summary:
- **Server-side authorization:** a single permission table, enforced on every route.
- **CSRF:** double-submit token.
- **Credentials and abuse:** Argon2id password hashing, login rate limiting and account lockout.
- **Sessions:** server-side sessions with an 8-hour expiry.
- **Injection:** parameterized SQL only.
- **XSS:** output escaping in the UI and safe-character input patterns.
- **Upload validation:** type, size, structure and row checks.
- **Secrets:** keys validated at startup and never kept in code.
- **Errors:** safe error responses that never return stack traces or submitted values.
- **Audit log:** tamper-evident hash chain.

## 5. Implementation notes

- Workflows live in `app/services`, security rules in `app/engine`, data access in `app/repo`, and HTTP handling in `app/api`.
- Every policy decision is stored with its rule, reason, evidence, thresholds and engine version, and is shown with
  a severity and recommended action.
- Issues found during review are listed with fixes and regression tests in `BUG_LIST.md` and `tests/test_regressions.py`.

## 6. Testing and results

62 automated tests pass (100%; the requirement is at least 80%), with 94% line coverage of `app/`. The policy engine scored
0 false positives and 0 false negatives on 21 labelled cases, including boundary cases. API decisions take about
23 ms (p50) on a laptop. bandit and pip-audit report no issues. The full table of T1–T6 and T-final cases with
input, expected, actual, evidence and pass/fail is in [test-results.md](test-results.md); raw measurements are in
[evidence/eval_results.json](evidence/eval_results.json).

## 7. Limitations and ethics

See [limitations-ethics.md](limitations-ethics.md): local HTTP only, simple key management, pseudonymization is not
anonymization, k-anonymity only, consent records kept after erasure, in-memory rate limiting, tamper evidence rather
than tamper proofing, synthetic data only.

## 8. Setup and use

Setup: [README](../README.md). Day-to-day use and recovery: [user-admin-guide.md](user-admin-guide.md).
Demonstration: [demo-script.md](demo-script.md).

## 9. Team contributions

| Member | Area | Main artifacts (files, PRs) | How it was verified |
|---|---|---|---|
| _A_ | _Backend / data / authentication_ | | |
| _B_ | _Security engine / evaluation_ | | |
| _C_ | _Frontend / reporting / integration_ | | |
| _D_ | _Automation, security testing, packaging, QA_ | | |
