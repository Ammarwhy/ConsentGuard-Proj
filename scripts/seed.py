import os
from datetime import datetime, timezone, timedelta
from app.repo.database import InitializeDatabase, DbSession
from app.repo.auth import HashUserPassword
from app.repo.audit import RecordAuditEvent


def SeedInitialData(PathToDb=None):
    InitializeDatabase(PathToDb)
    with DbSession(PathToDb) as Connection:
        SeedTables(Connection.cursor())

    # Seed an initial Genesis audit event (after the seed transaction has committed)
    RecordAuditEvent(
        ActorUsername="SYSTEM",
        ActorRole="SYSTEM",
        ActionType="SEED_INITIAL_DATA",
        Decision="ALLOW",
        DetailsDict={"Status": "Completed initial database seeding"},
        PathToDb=PathToDb
    )

    print("Initial seed data created successfully.")


def SeedTables(Cursor):

    # 1. Seed default accounts (Admin, Operator, Viewer)
    DefaultAccounts = [
        ("admin", "AdminPass123", "Admin"),
        ("operator", "OperatorPass123", "Operator"),
        ("viewer", "ViewerPass123", "Viewer")
    ]

    for Username, Password, Role in DefaultAccounts:
        Cursor.execute("SELECT COUNT(*) AS UserCount FROM Users WHERE Username = ?", (Username,))
        if Cursor.fetchone()["UserCount"] == 0:
            PasswordHash = HashUserPassword(Password)
            NowStr = datetime.now(timezone.utc).isoformat()
            Cursor.execute("""
                INSERT INTO Users (Username, PasswordHash, Role, CreatedAt)
                VALUES (?, ?, ?, ?)
            """, (Username, PasswordHash, Role, NowStr))


if __name__ == "__main__":
    SeedInitialData()
