# Limitations and Ethics

## Limitations

1. **Local deployment only.** The app runs over plain HTTP on `127.0.0.1`, so cookies are not marked `secure`.
   A real deployment needs HTTPS, `secure=True` cookies and a reverse proxy.
2. **Key management.** Keys live in a `.env` file read by the server process. There is no key rotation, hardware
   key store or separation between the people who run the server and the people who hold keys. Rotating a key
   requires re-encrypting all notes, which is not implemented.
3. **Pseudonymization is not anonymization.** Anyone with the pseudonym key and a subject ID can recompute the
   pseudonym. Quasi-identifiers (age, ZIP, gender) are stored in clear so they can be analysed.
4. **k-anonymity only.** The export suppresses small groups but does not generalise values or protect against
   attribute disclosure (l-diversity, t-closeness) or linkage across repeated exports.
5. **Erasure keeps consent records.** Erasure deletes submissions and withdraws consent, but the consent rows
   (with the raw subject identifier) remain as proof of consent and withdrawal. Backups and copies of the SQLite
   file are outside the app's control.
6. **Rate limiting is in memory and per IP.** It resets when the server restarts and does not work across several
   server instances. Account lockout is keyed on the username, so anyone who knows a username can keep that
   account locked by sending wrong passwords. This was chosen deliberately: keying on username plus IP would let a
   distributed attacker make many more guesses. A production system would add progressive delays, MFA, or an
   admin unlock.
7. **Audit log tamper evidence, not tamper proofing.** Someone with direct write access to the database file can
   drop the triggers and rebuild the chain. An external anchor (e.g. periodically publishing the latest hash) would
   be needed to detect that.
8. **Duplicate detection is exact and time-boxed.** An identical submission (same subject, purpose, version, fields
   and notes) within `DUPLICATE_WINDOW_HOURS` (default 24) is rejected; the same values after the window are
   accepted as a new observation. A near-duplicate with a single changed character is accepted.
9. **Evaluation scope.** The detection measures come from hand-written labelled cases and synthetic data; they show
   the rules behave as specified, not how they perform on real research data. Latency was measured on one laptop.
10. **Demo accounts.** The seeded passwords are published in the README for assessment and must be changed for any
    other use. There is no password reset or multi-factor authentication.

## Ethical considerations

- **Synthetic data only.** All seeded and fixture data is invented. No real participant data was used to build or
  test the system.
- **Consent first.** The system refuses to store data without active consent for the exact purpose and document
  version, and withdrawal takes effect immediately. This reflects the principle that participants control their data.
- **Data minimization.** Forms reject any field not in the schema, and logs store pseudonyms and counts instead of
  identifiers or clinical content.
- **Right to erasure.** Subjects can have their research data deleted on request; the action is restricted to admins,
  confirmed, and audited.
- **Transparency and accountability.** Every decision is stored with its rule, reason and thresholds, and every
  action is in a verifiable audit log, so reviewers can see why data was or was not processed.
- **Dual use.** The audit log records who looked at what. In a real deployment, staff should be told that their
  actions are logged, and access to the audit log should itself be limited (here: admins only).
- **Limits of the tool.** The system supports, but does not replace, ethics-board approval and legal review of a study.
