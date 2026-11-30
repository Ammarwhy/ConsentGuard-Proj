"""
This is where we do our authentication and password hashing.
Uses Argon2id via argon2-cffi.
Manages session creation, retrieval, and validation in SQLite.
"""

import secrets
from datetime import datetime, timezone, timedelta
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from app.repo.database import DbSession

Hasher = PasswordHasher()


def HashUserPassword(PlainPassword):
    # Hashes a password with Argon2id.
    return Hasher.hash(PlainPassword)


def VerifyUserPassword(PasswordHash, PlainPassword):
    # Verifies a plaintext password against the Argon2id hash. 
    try:
        return Hasher.verify(PasswordHash, PlainPassword)
    except VerifyMismatchError:
        return False


def CreateUserSession(UserId, SessionDurationHours=8, PathToDb=None):
    # Creates a secure, random session token and stores it in the database with an expiration time.
    # Returns the SessionId.

    SessionToken = secrets.token_hex(32)
    NowUtc = datetime.now(timezone.utc)
    ExpiryUtc = NowUtc + timedelta(hours=SessionDurationHours)

    with DbSession(PathToDb) as Connection:
        Connection.execute("""
            INSERT INTO Sessions (SessionId, UserId, CreatedAt, ExpiresAt)
            VALUES (?, ?, ?, ?)
        """, (SessionToken, UserId, NowUtc.isoformat(), ExpiryUtc.isoformat()))

    return SessionToken


def GetSessionUser(SessionId, PathToDb=None):
    """
    Looks up a session token.
    If valid and not expired, returns a dict of the user record.
    If expired or missing, returns None.
    """
    if not SessionId:
        return None

    with DbSession(PathToDb) as Connection:
        Row = Connection.execute("""
            SELECT Sessions.SessionId, Sessions.ExpiresAt, Users.UserId, Users.Username, Users.Role
            FROM Sessions
            JOIN Users ON Sessions.UserId = Users.UserId
            WHERE Sessions.SessionId = ?
        """, (SessionId,)).fetchone()

    if not Row:
        return None

    ExpiresAtStr = Row["ExpiresAt"]
    ExpiresAt = datetime.fromisoformat(ExpiresAtStr)
    NowUtc = datetime.now(timezone.utc)

    if NowUtc > ExpiresAt:
        # Session expired
        return None

    return {
        "UserId": Row["UserId"],
        "Username": Row["Username"],
        "Role": Row["Role"]
    }


def InvalidateUserSession(SessionId, PathToDb=None):
    # Deletes a session from the database on logout
    with DbSession(PathToDb) as Connection:
        Connection.execute("DELETE FROM Sessions WHERE SessionId = ?", (SessionId,))



def GetUserByUsername(Username, PathToDb=None):
    # Returns the user row (including the password hash) or None
    with DbSession(PathToDb) as Connection:
        Row = Connection.execute(
            "SELECT UserId, Username, PasswordHash, Role FROM Users WHERE Username = ?", (Username,)
        ).fetchone()
    return dict(Row) if Row else None


def PurgeExpiredSessions(PathToDb=None):
    # Removes sessions whose expiry time has passed (ISO-8601 UTC strings compare correctly as text)
    with DbSession(PathToDb) as Connection:
        Connection.execute("DELETE FROM Sessions WHERE ExpiresAt < ?", (datetime.now(timezone.utc).isoformat(),))


def ReserveLoginAttempt(Username, Threshold, LockMinutes, PathToDb=None):
    """
    Counts a login attempt BEFORE the password is checked, inside one locked transaction (BEGIN IMMEDIATE).
    Returns False if the account is currently locked; the caller must refuse without checking the password.
    The attempt that reaches Threshold sets the lock, so at most Threshold guesses are verified per lock
    period even when many requests arrive at once. A successful login clears the counter.
    Usernames that do not exist are tracked too, so lockout behaviour does not reveal which accounts exist.
    """
    NowUtc = datetime.now(timezone.utc)
    with DbSession(PathToDb, Immediate=True) as Connection:
        Row = Connection.execute("SELECT FailedCount, LockedUntil FROM LoginAttempts WHERE Username = ?", (Username,)).fetchone()
        if Row and Row["LockedUntil"] and Row["LockedUntil"] > NowUtc.isoformat():
            return False
        Attempts = (Row["FailedCount"] if Row and not Row["LockedUntil"] else 0) + 1
        LockedUntil = None
        if Attempts >= Threshold:
            LockedUntil = (NowUtc + timedelta(minutes=LockMinutes)).isoformat()
        Connection.execute("""
            INSERT INTO LoginAttempts (Username, FailedCount, LockedUntil) VALUES (?, ?, ?)
            ON CONFLICT(Username) DO UPDATE SET FailedCount = excluded.FailedCount, LockedUntil = excluded.LockedUntil
        """, (Username, 0 if LockedUntil else Attempts, LockedUntil))
    return True


def ClearFailedLogins(Username, PathToDb=None):
    with DbSession(PathToDb) as Connection:
        Connection.execute("DELETE FROM LoginAttempts WHERE Username = ?", (Username,))
