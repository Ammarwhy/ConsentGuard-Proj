# FastAPI dependencies for authentication and role enforcement.

from fastapi import Request, HTTPException, status, Depends
from app.repo.auth import GetSessionUser
from app.repo.audit import RecordAuditEvent

SessionCookieName = "ConsentGuardSession"

# Role-based access control (FR-5): which actions each role may perform.
#   VIEW  list data   CONFIG  change thresholds   AUDIT  read and verify the audit log
RolePermissions = {
    "Admin": ["VIEW", "CONFIG", "AUDIT"],
    "Operator": ["VIEW"],
    "Viewer": ["VIEW"]
}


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
    """Server-side authorization for one action (FR-5)."""
    def PermissionChecker(request: Request, ActiveUser=Depends(RequireAuthenticatedUser)):
        if RequiredAction not in RolePermissions.get(ActiveUser.get("Role"), []):
            RecordAuditEvent(
                ActorUsername=ActiveUser.get("Username"),
                ActorRole=ActiveUser.get("Role"),
                ActionType="UNAUTHORIZED_ACCESS_ATTEMPT",
                Decision="DENY",
                DetailsDict={"Path": request.url.path, "RequiredAction": RequiredAction}
            )
            # Generic message: the caller learns nothing about the protected resource
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={"ErrorCode": "ERR_PERM_002", "Message": "Forbidden. Insufficient permissions."}
            )
        return ActiveUser

    return PermissionChecker
