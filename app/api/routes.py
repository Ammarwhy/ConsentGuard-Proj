"""
FastAPI routes (the API / interface layer).

Routes only deal with HTTP: request validation (pydantic schemas), authorization (RequirePermission),
rate limits and responses. Data access lives in app/repo.

Every database access goes through DbSession, which always closes the connection and rolls back on
errors, so a failed request can never leave the database locked (bug C1). Audit events are recorded
after the database transaction has committed.
"""

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status

from app.api.dependencies import (
    CsrfCookieName,
    GenerateCsrfToken,
    RequireAuthenticatedUser,
    RequireCsrf,
    RequirePermission,
    SessionCookieName,
)
from app.api.ratelimit import ApiLimiter, LoginLimit
from app.api.schemas import (
    ConfigUpdateRequest,
    UserLoginRequest,
)
from app.config import Settings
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
