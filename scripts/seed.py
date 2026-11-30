import os
from datetime import datetime, timezone, timedelta
from app.repo.database import InitializeDatabase, DbSession
from app.repo.auth import HashUserPassword
from app.repo.audit import RecordAuditEvent
from app.engine.crypto import GeneratePseudonym, EncryptText, SubmissionFingerprint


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

    # 2. Seed Consent Versions
    StudyVersions = [
        ("v1.0", "General Health Research Study 2026", "By consenting, you allow your research data to be processed for survey-analysis.", "2026-01-01T00:00:00Z"),
        ("v2.0", "Clinical Observation Protocol", "Consent for clinical observation and health metric tracking.", "2026-06-01T00:00:00Z")
    ]

    for VersionId, Title, Content, CreatedAt in StudyVersions:
        Cursor.execute("SELECT COUNT(*) AS VerCount FROM ConsentVersions WHERE VersionId = ?", (VersionId,))
        if Cursor.fetchone()["VerCount"] == 0:
            Cursor.execute("""
                INSERT INTO ConsentVersions (VersionId, Title, ContentText, CreatedAt)
                VALUES (?, ?, ?, ?)
            """, (VersionId, Title, Content, CreatedAt))

    # 3. Seed Consents
    SampleConsents = [
        ("subject-001", "v1.0", "survey-analysis", "ACTIVE", "2026-06-10T10:00:00Z", None),
        ("subject-002", "v1.0", "survey-analysis", "WITHDRAWN", "2026-06-12T11:00:00Z", "2026-11-02T14:30:00Z"), # Seeded T1 Withdrawn case
        ("subject-003", "v2.0", "clinical-observation", "ACTIVE", "2026-07-01T09:00:00Z", None),
        ("subject-004", "v1.0", "survey-analysis", "ACTIVE", "2026-08-01T09:00:00Z", None),
        ("subject-005", "v1.0", "survey-analysis", "ACTIVE", "2026-08-01T09:00:00Z", None)
    ]

    for SubjId, VerId, Purpose, Status, ConsentedAt, WithdrawnAt in SampleConsents:
        Cursor.execute("SELECT COUNT(*) AS CCount FROM Consents WHERE SubjectId = ? AND Purpose = ?", (SubjId, Purpose))
        if Cursor.fetchone()["CCount"] == 0:
            Cursor.execute("""
                INSERT INTO Consents (SubjectId, ConsentVersion, Purpose, Status, ConsentedAt, WithdrawnAt)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (SubjId, VerId, Purpose, Status, ConsentedAt, WithdrawnAt))

    # 4. Seed Submissions (with pseudonyms and encrypted clinical notes) -- only the first time.
    # A marker records that demo submissions were seeded, so re-running the seed never brings back
    # records that were later erased or purged.
    Cursor.execute("SELECT 1 FROM SystemSettings WHERE ConfigKey = 'DemoSubmissionsSeeded'")
    if Cursor.fetchone():
        return
    Cursor.execute(
        "INSERT INTO SystemSettings (ConfigKey, ConfigValue, UpdatedAt, UpdatedBy) VALUES ('DemoSubmissionsSeeded', 'true', ?, 'SYSTEM')",
        (datetime.now(timezone.utc).isoformat(),)
    )

    # Dates are relative to today so the demo data never drifts out of the retention window (bug L7):
    # the three survey records stay fresh (one k=3 group for T5); subject-003's record is always expired (T4).
    def DaysAgo(Days):
        return (datetime.now(timezone.utc) - timedelta(days=Days)).replace(microsecond=0).isoformat()

    SampleSubmissions = [
        ("subject-001", "survey-analysis", "v1.0", 30, "10001", "M", "Patient reported normal vitals.", DaysAgo(12)),
        ("subject-004", "survey-analysis", "v1.0", 30, "10001", "M", "Patient reported minor fatigue.", DaysAgo(11)),
        ("subject-005", "survey-analysis", "v1.0", 30, "10001", "M", "Patient reported consistent sleep patterns.", DaysAgo(10)),
        ("subject-003", "clinical-observation", "v2.0", 68, "90210", "F", "Follow-up required for elevated blood sugar.", DaysAgo(400))  # Seeded T4 expired case
    ]

    for SubjId, Purpose, Ver, Age, Zip, Gender, Notes, SubmittedAt in SampleSubmissions:
        Pseudonym = GeneratePseudonym(SubjId)
        # Re-running the seed must not add the same demo record again (dates change every run, so match on purpose)
        Cursor.execute("SELECT COUNT(*) AS SCount FROM Submissions WHERE PseudonymId = ? AND Purpose = ?", (Pseudonym, Purpose))
        if Cursor.fetchone()["SCount"] == 0:
            Ciphertext, Nonce = EncryptText(Notes)
            Fingerprint = SubmissionFingerprint(Pseudonym, Purpose, Ver, Age, Zip, Gender, Notes)
            Cursor.execute("""
                INSERT INTO Submissions (
                    PseudonymId, Purpose, ConsentVersion, Age, ZipCode, Gender, EncryptedPayload, PayloadNonce, SubmittedAt, Status, ContentHash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?)
            """, (Pseudonym, Purpose, Ver, Age, Zip, Gender, Ciphertext, Nonce, SubmittedAt, Fingerprint))



if __name__ == "__main__":
    SeedInitialData()

