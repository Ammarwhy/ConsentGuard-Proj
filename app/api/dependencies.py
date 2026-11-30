# FastAPI dependencies for authentication, role enforcement, and CSRF protection.

import secrets
from fastapi import Request, HTTPException, status, Depends
from app.repo.auth import GetSessionUser
from app.repo.audit import RecordAuditEvent
from app.engine.rules import CheckRolePermission

SessionCookieName = "ConsentGuardSession"
CsrfCookieName = "ConsentGuardCsrf"
CsrfHeaderName = "X-CSRF-Token"

# Methods that change state and therefore need a CSRF token
UnsafeMethods = {"POST", "PUT", "PATCH", "DELETE"}

# Login is the one state-changing call made before the CSRF cookie exists
CsrfExemptPaths = {"/api/auth/login"}


def GenerateCsrfToken():
    # Generates a secure random 32-character token for CSRF defense.
    return secrets.token_hex(16)


def GetCurrentUser(request: Request):
    SessionToken = request.cookies.get(SessionCookieName)
    if not SessionToken:
        return None
    return GetSessionUser(SessionToken)


def RequireAuthenticatedUser(request: Request, ActiveUser=Depends(GetCurrentUser)):
    if not ActiveUser:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"ErrorCode": "ERR_AUTH_001", "Message": "Authentication required"}
        )
    return ActiveUser


def RequirePermission(RequiredAction: str):
    """
    Server-side authorization for one action (FR-5). The decision comes from the security engine's
    permission table (app/engine/rules.py), so the rules live in one place and are unit-tested.
    """
    def PermissionChecker(request: Request, ActiveUser=Depends(RequireAuthenticatedUser)):
        Verdict = CheckRolePermission(ActiveUser.get("Role"), RequiredAction)
        if Verdict["Decision"] != "ALLOW":
            RecordAuditEvent(
                ActorUsername=ActiveUser.get("Username"),
                ActorRole=ActiveUser.get("Role"),
                ActionType="UNAUTHORIZED_ACCESS_ATTEMPT",
                Decision="DENY",
                DetailsDict={"Path": request.url.path, "RequiredAction": RequiredAction, "Rule": Verdict["RuleName"]}
            )
            # Generic message: the caller learns nothing about the protected resource
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={"ErrorCode": "ERR_PERM_002", "Message": "Forbidden. Insufficient permissions."}
            )
        return ActiveUser

    return PermissionChecker


def RequireCsrf(request: Request):
    """
    Double-submit cookie check, applied to every API route (bug H2).
    For state-changing requests the X-CSRF-Token header must equal the ConsentGuardCsrf cookie.
    A cross-site page cannot read our cookie, so it cannot forge the header.
    """
    if request.method not in UnsafeMethods or request.url.path in CsrfExemptPaths:
        return

    CookieToken = request.cookies.get(CsrfCookieName) or ""
    HeaderToken = request.headers.get(CsrfHeaderName) or ""

    if not CookieToken or not HeaderToken or not secrets.compare_digest(CookieToken, HeaderToken):
        ActiveUser = GetCurrentUser(request) or {}
        RecordAuditEvent(
            ActorUsername=ActiveUser.get("Username", "ANONYMOUS"),
            ActorRole=ActiveUser.get("Role", "UNKNOWN"),
            ActionType="CSRF_CHECK_FAILED",
            Decision="DENY",
            DetailsDict={"Path": request.url.path, "Method": request.method}
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"ErrorCode": "ERR_CSRF_001", "Message": "Missing or invalid CSRF token."}
        )
