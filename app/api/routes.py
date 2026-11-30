"""
FastAPI routes (the API / interface layer).

Routes only deal with HTTP: request validation (pydantic schemas), authorization (RequirePermission)
and responses. Data access lives in app/repo.

Every database access goes through DbSession, which always closes the connection and rolls back on
errors, so a failed request can never leave the database locked. Audit events are recorded
after the database transaction has committed.
"""

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status

from app.api.dependencies import RequireAuthenticatedUser, RequirePermission, SessionCookieName
from app.api.schemas import ConfigUpdateRequest, UserLoginRequest
from app.config import Settings
from app.repo.audit import RecordAuditEvent, VerifyAuditChain
from app.repo.auth import (
    CreateUserSession,
    GetUserByUsername,
    HashUserPassword,
    InvalidateUserSession,
    PurgeExpiredSessions,
    VerifyUserPassword,
)
from app.repo.database import DbSession

ApiRouter = APIRouter(prefix="/api")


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
def LoginUser(request: Request, LoginData: UserLoginRequest, response: Response):
    UserRow = GetUserByUsername(LoginData.Username)
    PasswordIsValid = VerifyUserPassword(UserRow["PasswordHash"] if UserRow else DummyPasswordHash, LoginData.Password)

    if not UserRow or not PasswordIsValid:
        RecordAuditEvent(ActorUsername=LoginData.Username, ActorRole="UNKNOWN", ActionType="LOGIN_ATTEMPT",
                         Decision="DENY", DetailsDict={"Reason": "Invalid username or password"})
        Fail(status.HTTP_401_UNAUTHORIZED, "ERR_AUTH_002", "Invalid credentials")

    PurgeExpiredSessions()
    SessionToken = CreateUserSession(UserRow["UserId"], SessionDurationHours=Settings.SESSION_HOURS)

    # The cookie expires together with the server-side session
    response.set_cookie(key=SessionCookieName, value=SessionToken, max_age=Settings.SESSION_HOURS * 3600,
                        httponly=True, samesite="strict", secure=False)  # secure=True when served over HTTPS

    Audit(UserRow, "LOGIN_SUCCESS", "ALLOW", {"UserId": UserRow["UserId"]})
    return {"Message": "Login successful", "User": {"Username": UserRow["Username"], "Role": UserRow["Role"]}}


@ApiRouter.post("/auth/logout")
def LogoutUser(request: Request, response: Response, ActiveUser=Depends(RequireAuthenticatedUser)):
    SessionToken = request.cookies.get(SessionCookieName)
    if SessionToken:
        InvalidateUserSession(SessionToken)
    response.delete_cookie(SessionCookieName)
    Audit(ActiveUser, "LOGOUT", "ALLOW", {"UserId": ActiveUser["UserId"]})
    return {"Message": "Logged out successfully"}


@ApiRouter.get("/auth/me")
def GetCurrentActiveUser(ActiveUser=Depends(RequireAuthenticatedUser)):
    return {"User": ActiveUser}


# 2. AUDIT LOG & INTEGRITY VERIFICATION (FR-7)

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


# 3. SYSTEM CONFIGURATION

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
