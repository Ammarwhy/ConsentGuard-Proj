"""
Submission pipeline (FR-1 to FR-4), shared by the single-submit API and the JSON import.

Order of steps:
consent check (engine) -> policy decision recorded -> pseudonymise -> fingerprint (duplicate check)
-> encrypt notes -> store -> audit.
Audit events are written after the database transaction has committed.
"""

from datetime import datetime, timedelta, timezone

from app.engine.crypto import EncryptText, GeneratePseudonym, SubmissionFingerprint
from app.config import Settings
from app.engine.rules import CheckConsent
from app.repo.audit import RecordAuditEvent
from app.repo.database import DbSession
from app.repo.decisions import RecordPolicyDecision
from app.services import ServiceError


def ProcessSubmission(SubmissionData, ActiveUser, Source="API"):
    """
    Runs one validated ResearchSubmissionRequest through the privacy pipeline.
    Returns {"SubmissionId", "PseudonymId", "Decision"} or raises ServiceError (403 policy denial, 409 duplicate).
    """
    Pseudonym = GeneratePseudonym(SubmissionData.SubjectId)
    NowStr = datetime.now(timezone.utc).isoformat()
    SubmissionId = None
    IsDuplicate = False

    # BEGIN IMMEDIATE: the consent check, duplicate check and insert happen under one write lock, so a
    # withdrawal (or an identical request) cannot commit in between and slip past the checks
    with DbSession(Immediate=True) as Connection:
        ConsentsList = [dict(Row) for Row in Connection.execute("""
            SELECT ConsentRecordId, Purpose, Status, ConsentVersion, ConsentedAt, WithdrawnAt
            FROM Consents
            WHERE SubjectId = ?
        """, (SubmissionData.SubjectId,)).fetchall()]

        ConsentVerdict = CheckConsent(ConsentsList, SubmissionData.Purpose, SubmissionData.ConsentVersion)
        RecordPolicyDecision(Connection, "SUBMISSION_CONSENT_CHECK", ConsentVerdict, ActiveUser["Username"])

        if ConsentVerdict["Decision"] != "DENY":
            # Keyed fingerprint of the content: an identical resubmission within the duplicate window is
            # rejected (bug M1). Genuine repeat observations after the window are accepted.
            Fingerprint = SubmissionFingerprint(
                Pseudonym, SubmissionData.Purpose, SubmissionData.ConsentVersion, SubmissionData.Age,
                SubmissionData.ZipCode, SubmissionData.Gender, SubmissionData.ClinicalNotes
            )
            WindowStart = (datetime.now(timezone.utc) - timedelta(hours=Settings.DUPLICATE_WINDOW_HOURS)).isoformat()
            IsDuplicate = Connection.execute(
                "SELECT 1 FROM Submissions WHERE ContentHash = ? AND SubmittedAt >= ? LIMIT 1", (Fingerprint, WindowStart)
            ).fetchone() is not None

        if ConsentVerdict["Decision"] != "DENY" and not IsDuplicate:
            # Field-level encryption of the sensitive notes (FR-4)
            EncryptedPayload, Nonce = EncryptText(SubmissionData.ClinicalNotes)
            Cursor = Connection.execute("""
                INSERT INTO Submissions (
                    PseudonymId, Purpose, ConsentVersion, Age, ZipCode, Gender, EncryptedPayload, PayloadNonce, SubmittedAt, Status, ContentHash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?)
            """, (
                Pseudonym, SubmissionData.Purpose, SubmissionData.ConsentVersion, SubmissionData.Age,
                SubmissionData.ZipCode, SubmissionData.Gender, EncryptedPayload, Nonce, NowStr, Fingerprint
            ))
            SubmissionId = Cursor.lastrowid

    Actor = {"ActorUsername": ActiveUser["Username"], "ActorRole": ActiveUser["Role"]}

    if ConsentVerdict["Decision"] == "DENY":
        RecordAuditEvent(**Actor, ActionType="SUBMISSION_BLOCKED", Decision="DENY", DetailsDict={
            "PseudonymId": Pseudonym, "Rule": ConsentVerdict["RuleName"], "Reason": ConsentVerdict["Reason"], "Source": Source
        })
        raise ServiceError(403, "ERR_POLICY_001", ConsentVerdict["Reason"],
                           Decision=ConsentVerdict["Decision"], Rule=ConsentVerdict["RuleName"], Reason=ConsentVerdict["Reason"])

    if IsDuplicate:
        RecordAuditEvent(**Actor, ActionType="SUBMISSION_DUPLICATE", Decision="DENY", DetailsDict={
            "PseudonymId": Pseudonym, "Purpose": SubmissionData.Purpose, "Source": Source
        })
        raise ServiceError(409, "ERR_DUPLICATE_SUBMISSION", "An identical submission was already recorded.",
                           Rule="R-DUPLICATE")

    RecordAuditEvent(**Actor, ActionType="SUBMISSION_ACCEPTED", Decision="ALLOW", DetailsDict={
        "SubmissionId": SubmissionId, "PseudonymId": Pseudonym, "Purpose": SubmissionData.Purpose, "Source": Source
    })
    return {"SubmissionId": SubmissionId, "PseudonymId": Pseudonym, "Decision": ConsentVerdict}
