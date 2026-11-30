"""
This is where we build our database connection and schema setup.
Uses SQLite with WAL mode, parameterized queries, and audit immutability triggers.
"""

import sqlite3
from contextlib import contextmanager
from app import config

# How long a connection waits for another writer to finish before giving up (seconds)
BusyTimeoutSeconds = 10


def GetConnection(PathToDb=None):
    # Read the path at call time so tests can point the app at a temporary database
    TargetDb = PathToDb if PathToDb is not None else config.DatabasePath
    Connection = sqlite3.connect(TargetDb, timeout=BusyTimeoutSeconds)
    Connection.row_factory = sqlite3.Row
    Connection.execute("PRAGMA journal_mode=WAL")
    Connection.execute("PRAGMA foreign_keys=ON")
    return Connection


@contextmanager
def DbSession(PathToDb=None, Immediate=False):
    """
    Opens a connection for one unit of work and ALWAYS closes it.
    Commits when the block finishes, rolls back if it raises.
    Immediate=True takes the write lock up front (BEGIN IMMEDIATE), so a read-then-write
    sequence cannot interleave with another writer.
    """
    Connection = GetConnection(PathToDb)
    try:
        if Immediate:
            Connection.execute("BEGIN IMMEDIATE")
        yield Connection
        Connection.commit()
    except BaseException:
        Connection.rollback()
        raise
    finally:
        Connection.close()


def InitializeDatabase(PathToDb=None):
    with DbSession(PathToDb) as Connection:
        CreateSchema(Connection.cursor())


def AddColumnIfMissing(Cursor, TableName, ColumnName, ColumnType):
    # Table and column names here are fixed strings from this file, never user input
    ExistingColumns = [Row["name"] for Row in Cursor.execute(f"PRAGMA table_info({TableName})").fetchall()]
    if ColumnName not in ExistingColumns:
        Cursor.execute(f"ALTER TABLE {TableName} ADD COLUMN {ColumnName} {ColumnType}")


def CreateSchema(Cursor):

    # 1. Users table (for authentication and roles)
    Cursor.execute("""
        CREATE TABLE IF NOT EXISTS Users (
            UserId INTEGER PRIMARY KEY AUTOINCREMENT,
            Username TEXT UNIQUE NOT NULL,
            PasswordHash TEXT NOT NULL,
            Role TEXT NOT NULL,
            CreatedAt TEXT NOT NULL
        )
    """)

    # 2. Sessions table (for server-side session tracking)
    Cursor.execute("""
        CREATE TABLE IF NOT EXISTS Sessions (
            SessionId TEXT PRIMARY KEY,
            UserId INTEGER NOT NULL,
            CreatedAt TEXT NOT NULL,
            ExpiresAt TEXT NOT NULL,
            FOREIGN KEY (UserId) REFERENCES Users(UserId)
        )
    """)

    # 3. Consent Versions table (stores versioned legal/study consent text)
    Cursor.execute("""
        CREATE TABLE IF NOT EXISTS ConsentVersions (
            VersionId TEXT PRIMARY KEY,
            Title TEXT NOT NULL,
            ContentText TEXT NOT NULL,
            CreatedAt TEXT NOT NULL
        )
    """)

    # 4. Consents table (records each participant agreement or withdrawal)
    Cursor.execute("""
        CREATE TABLE IF NOT EXISTS Consents (
            ConsentRecordId INTEGER PRIMARY KEY AUTOINCREMENT,
            SubjectId TEXT NOT NULL,
            ConsentVersion TEXT NOT NULL,
            Purpose TEXT NOT NULL,
            Status TEXT NOT NULL,
            ConsentedAt TEXT NOT NULL,
            WithdrawnAt TEXT,
            FOREIGN KEY (ConsentVersion) REFERENCES ConsentVersions(VersionId)
        )
    """)

    # 5. Submissions table (stores research data with pseudonyms and encrypted values)
    Cursor.execute("""
        CREATE TABLE IF NOT EXISTS Submissions (
            SubmissionId INTEGER PRIMARY KEY AUTOINCREMENT,
            PseudonymId TEXT NOT NULL,
            Purpose TEXT NOT NULL,
            ConsentVersion TEXT NOT NULL,
            Age INTEGER,
            ZipCode TEXT,
            Gender TEXT,
            EncryptedPayload TEXT NOT NULL,
            PayloadNonce TEXT NOT NULL,
            SubmittedAt TEXT NOT NULL,
            Status TEXT NOT NULL DEFAULT 'ACTIVE'
        )
    """)

    # 6. Policy Decisions table (stores the explainable verdict for actions)
    Cursor.execute("""
        CREATE TABLE IF NOT EXISTS PolicyDecisions (
            DecisionId INTEGER PRIMARY KEY AUTOINCREMENT,
            ActionType TEXT NOT NULL,
            Decision TEXT NOT NULL,
            RuleName TEXT NOT NULL,
            Reason TEXT NOT NULL,
            EvidenceJson TEXT NOT NULL,
            EngineVersion TEXT NOT NULL,
            CreatedAt TEXT NOT NULL
        )
    """)

    # 7. Tamper-Evident Audit Log table (hash chain)
    Cursor.execute("""
        CREATE TABLE IF NOT EXISTS AuditLog (
            LogId INTEGER PRIMARY KEY AUTOINCREMENT,
            Timestamp TEXT NOT NULL,
            ActorUsername TEXT NOT NULL,
            ActorRole TEXT NOT NULL,
            ActionType TEXT NOT NULL,
            Decision TEXT NOT NULL,
            DetailsJson TEXT NOT NULL,
            PreviousHash TEXT NOT NULL,
            CurrentHash TEXT NOT NULL
        )
    """)

    # 8. Login attempts table (account lockout after repeated failures)
    Cursor.execute("""
        CREATE TABLE IF NOT EXISTS LoginAttempts (
            Username TEXT PRIMARY KEY,
            FailedCount INTEGER NOT NULL DEFAULT 0,
            LockedUntil TEXT
        )
    """)

    # 9. System Settings table (dynamic retention days and k-threshold)
    Cursor.execute("""
        CREATE TABLE IF NOT EXISTS SystemSettings (
            ConfigKey TEXT PRIMARY KEY,
            ConfigValue TEXT NOT NULL,
            UpdatedAt TEXT NOT NULL,
            UpdatedBy TEXT NOT NULL
        )
    """)

    # Insert default settings if they do not exist
    Cursor.execute("SELECT COUNT(*) AS TotalCount FROM SystemSettings WHERE ConfigKey = 'RetentionDays'")
    if Cursor.fetchone()["TotalCount"] == 0:
        Cursor.execute(
            "INSERT INTO SystemSettings (ConfigKey, ConfigValue, UpdatedAt, UpdatedBy) VALUES (?, ?, datetime('now'), ?)",
            ("RetentionDays", str(config.DefaultRetentionDays), "SYSTEM")
        )

    Cursor.execute("SELECT COUNT(*) AS TotalCount FROM SystemSettings WHERE ConfigKey = 'KThreshold'")
    if Cursor.fetchone()["TotalCount"] == 0:
        Cursor.execute(
            "INSERT INTO SystemSettings (ConfigKey, ConfigValue, UpdatedAt, UpdatedBy) VALUES (?, ?, datetime('now'), ?)",
            ("KThreshold", str(config.DefaultKThreshold), "SYSTEM")
        )

    # Schema upgrades for databases created by older versions (columns cannot be added by CREATE TABLE IF NOT EXISTS)
    AddColumnIfMissing(Cursor, "Submissions", "ContentHash", "TEXT")
    AddColumnIfMissing(Cursor, "PolicyDecisions", "ActorUsername", "TEXT")

    # Duplicate detection looks up the keyed fingerprint within a time window, so it needs a plain index.
    # (An earlier version used a UNIQUE index, which blocked genuine repeat observations forever.)
    Cursor.execute("DROP INDEX IF EXISTS UniqueSubmissionContent")
    Cursor.execute("CREATE INDEX IF NOT EXISTS SubmissionContentLookup ON Submissions(ContentHash, SubmittedAt)")

    # Older versions could leave several ACTIVE consents for one subject and purpose (re-consent never
    # superseded). Keep only the newest ACTIVE row; the older ones become SUPERSEDED.
    Cursor.execute("""
        UPDATE Consents SET Status = 'SUPERSEDED'
        WHERE Status = 'ACTIVE' AND ConsentRecordId NOT IN (
            SELECT MAX(ConsentRecordId) FROM Consents WHERE Status = 'ACTIVE' GROUP BY SubjectId, Purpose
        )
    """)

    # SQLite triggers to prevent tampering with the audit log table
    # Any attempt to UPDATE or DELETE an audit entry will immediately raise an error
    Cursor.execute("""
        CREATE TRIGGER IF NOT EXISTS BlockAuditUpdate
        BEFORE UPDATE ON AuditLog
        BEGIN
            SELECT RAISE(ABORT, 'Audit log is append-only. Modification is strictly prohibited.');
        END;
    """)

    Cursor.execute("""
        CREATE TRIGGER IF NOT EXISTS BlockAuditDelete
        BEFORE DELETE ON AuditLog
        BEGIN
            SELECT RAISE(ABORT, 'Audit log is append-only. Deletion is strictly prohibited.');
        END;
    """)


if __name__ == "__main__":
    InitializeDatabase()
    print("Database schema created successfully.")

