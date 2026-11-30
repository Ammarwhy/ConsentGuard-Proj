"""
Delete workflow (FR-6, bug H1): subject erasure and retention purge.

Erasure deletes all of the subject's research submissions and withdraws their active consents, so no
further processing is possible. Consent records are kept (status WITHDRAWN) as proof of what the subject
agreed to and when they withdrew; see docs/limitations-ethics.md.
"""

from datetime import datetime, timezone

from app.engine.crypto import GeneratePseudonym
from app.engine.rules import CheckRetention, CurrentEngineVersion
from app.repo.audit import RecordAuditEvent
from app.repo.database import DbSession
from app.repo.decisions import RecordPolicyDecision
from app.repo.settings import GetPolicySettings
from app.services import ServiceError


def EraseSubject(SubjectId, ActiveUser):
    Pseudonym = GeneratePseudonym(SubjectId)
    NowStr = datetime.now(timezone.utc).isoformat()

    with DbSession(Immediate=True) as Connection:
        KnownConsents = Connection.execute("SELECT COUNT(*) AS Total FROM Consents WHERE SubjectId = ?", (SubjectId,)).fetchone()["Total"]
        SubmissionsDeleted = Connection.execute("DELETE FROM Submissions WHERE PseudonymId = ?", (Pseudonym,)).rowcount
        ConsentsWithdrawn = Connection.execute(
            "UPDATE Consents SET Status = 'WITHDRAWN', WithdrawnAt = ? WHERE SubjectId = ? AND Status = 'ACTIVE'",
            (NowStr, SubjectId)
        ).rowcount

        Found = bool(KnownConsents or SubmissionsDeleted)
        if Found:
            RecordPolicyDecision(Connection, "ERASURE", {
                "Decision": "ALLOW",
                "RuleName": "R-ERASURE-COMPLETED",
                "Reason": f"Subject erasure: {SubmissionsDeleted} submission(s) deleted, {ConsentsWithdrawn} consent(s) withdrawn.",
                "Evidence": {"PseudonymId": Pseudonym, "SubmissionsDeleted": SubmissionsDeleted, "ConsentsWithdrawn": ConsentsWithdrawn},
                "EngineVersion": CurrentEngineVersion
            }, ActiveUser["Username"])

    RecordAuditEvent(
        ActorUsername=ActiveUser["Username"],
        ActorRole=ActiveUser["Role"],
        ActionType="SUBJECT_ERASED" if Found else "SUBJECT_ERASE_NOT_FOUND",
        Decision="ALLOW" if Found else "DENY",
        # Only the pseudonym and counts are logged, never the raw subject identifier
        DetailsDict={"PseudonymId": Pseudonym, "SubmissionsDeleted": SubmissionsDeleted, "ConsentsWithdrawn": ConsentsWithdrawn}
    )

    if not Found:
        raise ServiceError(404, "ERR_SUBJECT_NOT_FOUND", "No consent or submissions exist for this subject.")

    return {"PseudonymId": Pseudonym, "SubmissionsDeleted": SubmissionsDeleted, "ConsentsWithdrawn": ConsentsWithdrawn}


def PurgeExpiredRecords(ActiveUser):
    with DbSession(Immediate=True) as Connection:
        RetentionDays, _ = GetPolicySettings(Connection)
        Rows = Connection.execute("SELECT SubmissionId, SubmittedAt FROM Submissions WHERE Status = 'ACTIVE'").fetchall()
        ExpiredIds = [Row["SubmissionId"] for Row in Rows
                      if CheckRetention(Row["SubmittedAt"], RetentionDays)["Decision"] == "DENY"]
        Connection.executemany("DELETE FROM Submissions WHERE SubmissionId = ?", [(Item,) for Item in ExpiredIds])

        RecordPolicyDecision(Connection, "RETENTION_PURGE", {
            "Decision": "ALLOW",
            "RuleName": "R-RETENTION-PURGED",
            "Reason": f"Deleted {len(ExpiredIds)} record(s) older than {RetentionDays} days.",
            "Evidence": {"RetentionDays": RetentionDays, "RecordsPurged": len(ExpiredIds), "SubmissionIds": ExpiredIds},
            "EngineVersion": CurrentEngineVersion
        }, ActiveUser["Username"])

    RecordAuditEvent(
        ActorUsername=ActiveUser["Username"],
        ActorRole=ActiveUser["Role"],
        ActionType="RETENTION_PURGE",
        Decision="ALLOW",
        DetailsDict={"RetentionDays": RetentionDays, "RecordsPurged": len(ExpiredIds)}
    )
    return {"RecordsPurged": len(ExpiredIds), "RetentionDays": RetentionDays}
