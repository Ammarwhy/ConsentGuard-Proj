"""
FastAPI routes (the API / interface layer).

Routes only deal with HTTP: request validation (pydantic schemas), authorization (RequirePermission),
rate limits and responses. The workflows live in app/services, the security rules in app/engine,
and data access in app/repo.

Every database access goes through DbSession, which always closes the connection and rolls back on
errors, so a failed request can never leave the database locked (bug C1). Audit events are recorded
after the database transaction has committed.
"""

from datetime import datetime, timezone
from typing import Literal, Optional

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, Response, UploadFile, status

from app.api.dependencies import (
    CsrfCookieName,
    GenerateCsrfToken,
    RequireAuthenticatedUser,
    RequireCsrf,
    RequirePermission,
    SessionCookieName,
)
from app.api.ratelimit import ApiLimiter, LoginLimit, SensitiveLimit
from app.api.schemas import (
    ConfigUpdateRequest,
    ConsentAgreementRequest,
    ConsentVersionCreateRequest,
    ConsentWithdrawalRequest,
    PurposeType,
    ResearchSubmissionRequest,
    RetentionPurgeRequest,
    SubjectErasureRequest,
    UserLoginRequest,
)
from app.config import Settings
from app.engine.crypto import GeneratePseudonym
from app.engine.rules import DescribeOutcome
from app.repo.audit import RecordAuditEvent, VerifyAuditChain
from app.repo.auth import (
    ClearFailedLogins,
    CreateUserSession,
    GetUserByUsername,
    HashUserPassword,
    InvalidateUserSession,
    PurgeExpiredSessions,
    ReserveLoginAttempt,
    VerifyUserPassword,
)
from app.repo.database import DbSession
from app.repo.decisions import ListPolicyDecisions
from app.services.erasure import EraseSubject, PurgeExpiredRecords
from app.services.exports import BuildSanitizedExport, ExportToCsv
from app.services.imports import ImportSubmissions
from app.services.submissions import ProcessSubmission

# RequireCsrf runs for every API route; it only checks state-changing methods (bug H2)
ApiRouter = APIRouter(prefix="/api", dependencies=[Depends(RequireCsrf)])

# Used when a username does not exist, so a failed login takes the same time either way
# (response timing must not reveal which accounts exist)
DummyPasswordHash = HashUserPassword("timing-equaliser-not-a-real-password")


def UtcNow():
    return datetime.now(timezone.utc).isoformat()


def Audit(ActiveUser, ActionType, Decision, DetailsDict):
    RecordAuditEvent(ActorUsername=ActiveUser["Username"], ActorRole=ActiveUser["Role"],
                     ActionType=ActionType, Decision=Decision, DetailsDict=DetailsDict)


def Fail(StatusCode, ErrorCode, Message):
    raise HTTPException(status_code=StatusCode, detail={"ErrorCode": ErrorCode, "Message": Message})


# 1. AUTHENTICATION

@ApiRouter.post("/auth/login")
@ApiLimiter.limit(LoginLimit)
def LoginUser(request: Request, LoginData: UserLoginRequest, response: Response):
    # Every attempt is counted before the password is checked, atomically, so parallel guesses cannot
    # exceed the limit; locked accounts are refused without verifying the password (bug H3)
    if not ReserveLoginAttempt(LoginData.Username, Settings.LOCKOUT_THRESHOLD, Settings.LOCKOUT_MINUTES):
        RecordAuditEvent(ActorUsername=LoginData.Username, ActorRole="UNKNOWN", ActionType="LOGIN_LOCKED",
                         Decision="DENY", DetailsDict={"Reason": "Account temporarily locked after repeated failures"})
        Fail(status.HTTP_429_TOO_MANY_REQUESTS, "ERR_AUTH_LOCKED", "Too many failed attempts. Try again later.")

    UserRow = GetUserByUsername(LoginData.Username)
    PasswordIsValid = VerifyUserPassword(UserRow["PasswordHash"] if UserRow else DummyPasswordHash, LoginData.Password)

    if not UserRow or not PasswordIsValid:
        RecordAuditEvent(ActorUsername=LoginData.Username, ActorRole="UNKNOWN", ActionType="LOGIN_ATTEMPT",
                         Decision="DENY", DetailsDict={"Reason": "Invalid username or password"})
        Fail(status.HTTP_401_UNAUTHORIZED, "ERR_AUTH_002", "Invalid credentials")

    ClearFailedLogins(LoginData.Username)
    PurgeExpiredSessions()
    SessionToken = CreateUserSession(UserRow["UserId"], SessionDurationHours=Settings.SESSION_HOURS)
    CsrfToken = GenerateCsrfToken()
    CookieLifetimeSeconds = Settings.SESSION_HOURS * 3600

    # Both cookies expire together with the server-side session (bug L5)
    response.set_cookie(key=SessionCookieName, value=SessionToken, max_age=CookieLifetimeSeconds,
                        httponly=True, samesite="strict", secure=False)  # secure=True when served over HTTPS
    response.set_cookie(key=CsrfCookieName, value=CsrfToken, max_age=CookieLifetimeSeconds,
                        httponly=False, samesite="strict", secure=False)  # readable by our JS for the CSRF header

    Audit(UserRow, "LOGIN_SUCCESS", "ALLOW", {"UserId": UserRow["UserId"]})
    return {"Message": "Login successful", "User": {"Username": UserRow["Username"], "Role": UserRow["Role"]}, "CsrfToken": CsrfToken}


@ApiRouter.post("/auth/logout")
def LogoutUser(request: Request, response: Response, ActiveUser=Depends(RequireAuthenticatedUser)):
    SessionToken = request.cookies.get(SessionCookieName)
    if SessionToken:
        InvalidateUserSession(SessionToken)
    response.delete_cookie(SessionCookieName)
    response.delete_cookie(CsrfCookieName)
    Audit(ActiveUser, "LOGOUT", "ALLOW", {"UserId": ActiveUser["UserId"]})
    return {"Message": "Logged out successfully"}


@ApiRouter.get("/auth/me")
def GetCurrentActiveUser(ActiveUser=Depends(RequireAuthenticatedUser)):
    return {"User": ActiveUser}


# 2. CONSENT MANAGEMENT (FR-1)

@ApiRouter.get("/consent/versions")
def ListConsentVersions(ActiveUser=Depends(RequirePermission("VIEW"))):
    """Lists the consent documents subjects can agree to."""
    with DbSession() as Connection:
        Rows = Connection.execute(
            "SELECT VersionId, Title, ContentText, CreatedAt FROM ConsentVersions ORDER BY CreatedAt, VersionId"
        ).fetchall()
    return {"Versions": [dict(Row) for Row in Rows]}


@ApiRouter.post("/consent/versions")
def CreateConsentVersion(VersionData: ConsentVersionCreateRequest, ActiveUser=Depends(RequirePermission("CONFIG"))):
    """Publishes a new consent document version. Existing versions are never edited."""
    with DbSession(Immediate=True) as Connection:
        Exists = Connection.execute("SELECT 1 FROM ConsentVersions WHERE VersionId = ?", (VersionData.VersionId,)).fetchone()
        if not Exists:
            Connection.execute(
                "INSERT INTO ConsentVersions (VersionId, Title, ContentText, CreatedAt) VALUES (?, ?, ?, ?)",
                (VersionData.VersionId, VersionData.Title, VersionData.ContentText, UtcNow())
            )

    Audit(ActiveUser, "CONSENT_VERSION_REJECTED" if Exists else "CONSENT_VERSION_CREATED",
          "DENY" if Exists else "ALLOW", {"VersionId": VersionData.VersionId, "Title": VersionData.Title})
    if Exists:
        Fail(status.HTTP_409_CONFLICT, "ERR_VERSION_EXISTS", f"Consent version '{VersionData.VersionId}' already exists.")
    return {"Message": "Consent version created", "VersionId": VersionData.VersionId}


@ApiRouter.post("/consent/agree")
@ApiLimiter.limit(SensitiveLimit)
def RecordSubjectConsent(request: Request, ConsentData: ConsentAgreementRequest, ActiveUser=Depends(RequirePermission("CONSENT"))):
    """
    Records consent for one subject, purpose and document version.
    - unknown version             -> 400 ERR_CONSENT_VERSION
    - same version already active -> 409 ERR_CONSENT_EXISTS
    - different version active    -> the old consent becomes SUPERSEDED and the new one is ACTIVE
    """
    Pseudonym = GeneratePseudonym(ConsentData.SubjectId)
    Outcome = "RECORDED"
    SupersededVersion = None

    # One locked transaction, so two simultaneous requests cannot both create an ACTIVE consent
    with DbSession(Immediate=True) as Connection:
        VersionRow = Connection.execute(
            "SELECT VersionId FROM ConsentVersions WHERE VersionId = ?", (ConsentData.ConsentVersion,)
        ).fetchone()
        # Newest ACTIVE consent for this subject and purpose (legacy data may hold more than one)
        ActiveRow = Connection.execute(
            "SELECT ConsentRecordId, ConsentVersion FROM Consents WHERE SubjectId = ? AND Purpose = ? AND Status = 'ACTIVE' "
            "ORDER BY ConsentRecordId DESC LIMIT 1",
            (ConsentData.SubjectId, ConsentData.Purpose)
        ).fetchone()

        if not VersionRow:
            Outcome = "BAD_VERSION"
        elif ActiveRow and ActiveRow["ConsentVersion"] == ConsentData.ConsentVersion:
            Outcome = "ALREADY_ACTIVE"
        else:
            if ActiveRow:
                SupersededVersion = ActiveRow["ConsentVersion"]
                Connection.execute(
                    "UPDATE Consents SET Status = 'SUPERSEDED' WHERE SubjectId = ? AND Purpose = ? AND Status = 'ACTIVE'",
                    (ConsentData.SubjectId, ConsentData.Purpose)
                )
            Connection.execute("""
                INSERT INTO Consents (SubjectId, ConsentVersion, Purpose, Status, ConsentedAt, WithdrawnAt)
                VALUES (?, ?, ?, 'ACTIVE', ?, NULL)
            """, (ConsentData.SubjectId, ConsentData.ConsentVersion, ConsentData.Purpose, UtcNow()))

    if Outcome == "BAD_VERSION":
        Audit(ActiveUser, "CONSENT_REJECTED", "DENY",
              {"PseudonymId": Pseudonym, "Reason": "Unknown consent version", "ConsentVersion": ConsentData.ConsentVersion})
        Fail(status.HTTP_400_BAD_REQUEST, "ERR_CONSENT_VERSION", f"Consent version '{ConsentData.ConsentVersion}' does not exist.")

    if Outcome == "ALREADY_ACTIVE":
        Audit(ActiveUser, "CONSENT_REJECTED", "DENY",
              {"PseudonymId": Pseudonym, "Reason": "Consent already active", "Purpose": ConsentData.Purpose,
               "ConsentVersion": ConsentData.ConsentVersion})
        Fail(status.HTTP_409_CONFLICT, "ERR_CONSENT_EXISTS", "This subject already has active consent for this purpose and version.")

    Audit(ActiveUser, "CONSENT_RECORDED", "ALLOW",
          {"PseudonymId": Pseudonym, "Purpose": ConsentData.Purpose, "ConsentVersion": ConsentData.ConsentVersion,
           "SupersededVersion": SupersededVersion})
    return {"Message": "Consent recorded successfully", "PseudonymId": Pseudonym, "SupersededVersion": SupersededVersion}


@ApiRouter.post("/consent/withdraw")
@ApiLimiter.limit(SensitiveLimit)
def WithdrawSubjectConsent(request: Request, WithdrawalData: ConsentWithdrawalRequest, ActiveUser=Depends(RequirePermission("CONSENT"))):
    """Withdraws consent for a specific subject and purpose (T1)."""
    with DbSession() as Connection:
        RowsAffected = Connection.execute("""
            UPDATE Consents
            SET Status = 'WITHDRAWN', WithdrawnAt = ?
            WHERE SubjectId = ? AND Purpose = ? AND Status = 'ACTIVE'
        """, (UtcNow(), WithdrawalData.SubjectId, WithdrawalData.Purpose)).rowcount

    Pseudonym = GeneratePseudonym(WithdrawalData.SubjectId)
    Audit(ActiveUser, "CONSENT_WITHDRAWN" if RowsAffected else "CONSENT_WITHDRAW_NOT_FOUND",
          "ALLOW" if RowsAffected else "DENY",
          {"PseudonymId": Pseudonym, "Purpose": WithdrawalData.Purpose, "RowsUpdated": RowsAffected})

    if not RowsAffected:
        # Nothing was withdrawn: say so clearly instead of reporting success (bug M3)
        Fail(status.HTTP_404_NOT_FOUND, "ERR_CONSENT_NOT_FOUND", "No active consent found for this subject and purpose.")
    return {"Message": "Consent withdrawn successfully", "RowsUpdated": RowsAffected}


# 3. RESEARCH SUBMISSIONS (FR-2, FR-3, FR-4)

@ApiRouter.post("/submissions/submit")
@ApiLimiter.limit(SensitiveLimit)
def SubmitResearchData(request: Request, SubmissionData: ResearchSubmissionRequest, ActiveUser=Depends(RequirePermission("SUBMIT"))):
    Result = ProcessSubmission(SubmissionData, ActiveUser)
    return {"Message": "Submission processed successfully", **Result}


@ApiRouter.post("/submissions/import")
@ApiLimiter.limit(SensitiveLimit)
def ImportResearchData(request: Request, File: UploadFile = File(...), ActiveUser=Depends(RequirePermission("SUBMIT"))):
    """Imports a JSON file of submissions. Each row is validated and processed like a single submission."""
    return ImportSubmissions(File.filename, File.content_type, File.file, ActiveUser)


@ApiRouter.get("/submissions/list")
def ListSubmissions(ActiveUser=Depends(RequirePermission("VIEW"))):
    """Lists research submissions with pseudonyms only (no raw subject IDs, no clinical notes)."""
    with DbSession() as Connection:
        Rows = Connection.execute("""
            SELECT SubmissionId, PseudonymId, Purpose, ConsentVersion, Age, ZipCode, Gender, SubmittedAt, Status
            FROM Submissions ORDER BY SubmissionId DESC
        """).fetchall()
    return {"Submissions": [dict(Row) for Row in Rows]}


# 4. EXPORT / DELETE WORKFLOW (FR-6)

@ApiRouter.get("/submissions/export")
@ApiLimiter.limit(SensitiveLimit)
def ExportSubmissions(request: Request, Purpose: PurposeType, ActiveUser=Depends(RequirePermission("EXPORT"))):
    return BuildSanitizedExport(Purpose, ActiveUser)


@ApiRouter.get("/submissions/export.csv")
@ApiLimiter.limit(SensitiveLimit)
def DownloadExportReport(request: Request, Purpose: PurposeType, ActiveUser=Depends(RequirePermission("EXPORT"))):
    """The same sanitized export as a downloadable CSV report (M10)."""
    Result = BuildSanitizedExport(Purpose, ActiveUser, Format="CSV")
    FileName = f"consentguard-{Purpose}-{datetime.now(timezone.utc):%Y%m%d}.csv"
    return Response(
        content=ExportToCsv(Result),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{FileName}"',
            "X-Suppressed-Records": str(Result["SuppressedCount"]),
            "X-Expired-Records-Excluded": str(Result["ExpiredRecordsExcluded"]),
        }
    )


@ApiRouter.post("/subjects/erase")
@ApiLimiter.limit(SensitiveLimit)
def EraseSubjectData(request: Request, EraseData: SubjectErasureRequest, ActiveUser=Depends(RequirePermission("DELETE"))):
    """Right to erasure: deletes the subject's submissions and withdraws their consents (Admin, confirmed)."""
    return {"Message": "Subject data erased", **EraseSubject(EraseData.SubjectId, ActiveUser)}


@ApiRouter.post("/retention/purge")
def PurgeExpired(PurgeData: RetentionPurgeRequest, ActiveUser=Depends(RequirePermission("DELETE"))):
    """Deletes every record older than the retention window (Admin, confirmed)."""
    return {"Message": "Retention purge completed", **PurgeExpiredRecords(ActiveUser)}


@ApiRouter.get("/decisions")
def ListDecisions(
    ActionType: Optional[Literal["SUBMISSION_CONSENT_CHECK", "EXPORT", "ERASURE", "RETENTION_PURGE"]] = None,
    Decision: Optional[Literal["ALLOW", "DENY", "FLAG"]] = None,
    Limit: int = Query(100, ge=1, le=500),
    ActiveUser=Depends(RequirePermission("HISTORY"))
):
    """Decision history with severity and recommended action for each result (M7)."""
    Decisions = ListPolicyDecisions(ActionType=ActionType, Decision=Decision, Limit=Limit)
    for Item in Decisions:
        Item.update(DescribeOutcome(Item["RuleName"], Item["Decision"]))
    return {"Decisions": Decisions}


# 5. AUDIT LOG & INTEGRITY VERIFICATION (FR-7)

@ApiRouter.get("/audit/logs")
def GetAuditLogs(ActiveUser=Depends(RequirePermission("AUDIT"))):
    with DbSession() as Connection:
        Rows = Connection.execute("""
            SELECT LogId, Timestamp, ActorUsername, ActorRole, ActionType, Decision, DetailsJson, PreviousHash, CurrentHash
            FROM AuditLog ORDER BY LogId DESC LIMIT 100
        """).fetchall()
    return {"AuditLogs": [dict(Row) for Row in Rows]}


@ApiRouter.post("/audit/verify")
def VerifyAuditLogIntegrity(ActiveUser=Depends(RequirePermission("AUDIT"))):
    VerificationResult = VerifyAuditChain()
    Audit(ActiveUser, "AUDIT_VERIFICATION_CHECK", "ALLOW" if VerificationResult["IsValid"] else "TAMPERING_DETECTED",
          {"VerificationResult": VerificationResult})
    return VerificationResult


# 6. SYSTEM CONFIGURATION

@ApiRouter.get("/config")
def GetSystemConfig(ActiveUser=Depends(RequirePermission("CONFIG"))):
    with DbSession() as Connection:
        Rows = Connection.execute("SELECT ConfigKey, ConfigValue, UpdatedAt, UpdatedBy FROM SystemSettings").fetchall()
    return {"Settings": [dict(Row) for Row in Rows]}


@ApiRouter.post("/config/update")
def UpdateSystemConfig(ConfigData: ConfigUpdateRequest, ActiveUser=Depends(RequirePermission("CONFIG"))):
    NowStr = UtcNow()
    UpdatedSettings = {}

    # Locked read-then-update, so the logged "From" value is always the value actually replaced
    with DbSession(Immediate=True) as Connection:
        for ConfigKey, NewValue in (("RetentionDays", ConfigData.RetentionDays), ("KThreshold", ConfigData.KThreshold)):
            if NewValue is None:
                continue
            Previous = Connection.execute("SELECT ConfigValue FROM SystemSettings WHERE ConfigKey = ?", (ConfigKey,)).fetchone()
            Connection.execute(
                "UPDATE SystemSettings SET ConfigValue = ?, UpdatedAt = ?, UpdatedBy = ? WHERE ConfigKey = ?",
                (str(NewValue), NowStr, ActiveUser["Username"], ConfigKey)
            )
            # Old and new values are both logged so threshold changes are traceable
            UpdatedSettings[ConfigKey] = {"From": Previous["ConfigValue"] if Previous else None, "To": NewValue}

    Audit(ActiveUser, "CONFIG_UPDATE", "ALLOW", {"Changes": UpdatedSettings})
    return {"Message": "Configuration updated successfully", "UpdatedSettings": UpdatedSettings}
