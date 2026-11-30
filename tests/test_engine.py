# Here we have implemented all the Tests which we go on to make an API for in test_api

import os
import sqlite3
import pytest
from app.engine.rules import (
    CheckConsent,
    CheckPurposeMatch,
    CheckRetention,
    AssessReidentificationRisk,
    CheckRolePermission
)
from app.engine.crypto import (
    GeneratePseudonym,
    EncryptText,
    DecryptText
)
from app.repo.database import InitializeDatabase
from app.repo.audit import RecordAuditEvent, VerifyAuditChain


def test_T1_WithdrawnConsentBlocksProcessing():
   # 1: Withdrawn consent returns DENY with rule R-CONSENT-WITHDRAWN
    MockConsents = [
        {
            "Purpose": "survey-analysis",
            "Status": "WITHDRAWN",
            "ConsentVersion": "v1.0",
            "WithdrawnAt": "2026-11-01"
        }
    ]
    Result = CheckConsent(MockConsents, "survey-analysis")
    assert Result["Decision"] == "DENY"
    assert Result["RuleName"] == "R-CONSENT-WITHDRAWN"


def test_T1_VersionMismatchBlocksProcessing():
    # FR-1: Mismatched consent version returns DENY with rule R-VERSION-MISMATCH
    MockConsents = [
        {
            "Purpose": "survey-analysis",
            "Status": "ACTIVE",
            "ConsentVersion": "v1.0"
        }
    ]
    Result = CheckConsent(MockConsents, "survey-analysis", RequestedVersion="v2.0")
    assert Result["Decision"] == "DENY"
    assert Result["RuleName"] == "R-VERSION-MISMATCH"


def test_T2_PurposeMismatchBlocksProcessing():
    # T2: Purpose mismatch returns DENY with rule R-PURPOSE-MISMATCH.
    Result = CheckPurposeMatch("survey-analysis", "commercial-marketing")
    assert Result["Decision"] == "DENY"
    assert Result["RuleName"] == "R-PURPOSE-MISMATCH"


def test_T3_UnauthorizedRoleBlocked():
    # T3: Unauthorized role export returns DENY with rule R-ROLE-DENIED.
    Result = CheckRolePermission("Viewer", "EXPORT")
    assert Result["Decision"] == "DENY"
    assert Result["RuleName"] == "R-ROLE-DENIED"


def test_T4_RetentionExpiryDetected():
    # T4: Old record past retention window returns DENY with rule R-RETENTION-EXPIRED
    OldTimestamp = "2025-01-01 12:00:00"
    Result = CheckRetention(OldTimestamp, AllowedRetentionDays=90)
    assert Result["Decision"] == "DENY"
    assert Result["RuleName"] == "R-RETENTION-EXPIRED"


def test_T5_ReidentificationRiskFlagged():
    # T5: Small groups with fewer than k members trigger re-identification flag
    MockSampleRecords = [
        {"Age": 25, "ZipCode": "10001", "Gender": "M"},
        {"Age": 25, "ZipCode": "10001", "Gender": "M"},
        {"Age": 72, "ZipCode": "99999", "Gender": "F"} # Unique outlier
    ]
    Result = AssessReidentificationRisk(
        MockSampleRecords,
        QuasiIdentifierFields=["Age", "ZipCode", "Gender"],
        KThreshold=3
    )
    assert Result["Decision"] == "FLAG"
    assert Result["RuleName"] == "R-REID-RISK"


def test_FieldEncryptionAndDecryption():
    # Verifies that AES-256-GCM encryption and decryption preserves content
    SampleText = "Subject reported high stress levels"
    CiphertextHex, NonceHex = EncryptText(SampleText)
    RecoveredText = DecryptText(CiphertextHex, NonceHex)
    assert RecoveredText == SampleText


def test_DeterministicPseudonymGeneration():
    # Verifies that pseudonyms are deterministic given the same identifier
    IdA1 = GeneratePseudonym("patient-1234")
    IdA2 = GeneratePseudonym("patient-1234")
    IdB = GeneratePseudonym("patient-5678")
    assert IdA1 == IdA2
    assert IdA1 != IdB
    assert IdA1.startswith("SUBJ-")


def test_AuditLogChainIntegrityAndTamperDetection(tmp_path):
    # Verifies that the audit log maintains an intact hash chain and detects alteration
    TempDb = str(tmp_path / "test_audit.db")
    InitializeDatabase(TempDb)

    # Append 3 events
    RecordAuditEvent("alice", "Operator", "SUBMISSION", "ALLOW", {"record": 1}, PathToDb=TempDb)
    RecordAuditEvent("bob", "Admin", "CONFIG_CHANGE", "ALLOW", {"retention": 60}, PathToDb=TempDb)
    RecordAuditEvent("carol", "Viewer", "EXPORT_ATTEMPT", "DENY", {"reason": "forbidden"}, PathToDb=TempDb)

    # Verify chain
    Verification = VerifyAuditChain(TempDb)
    assert Verification["IsValid"] is True
    assert Verification["TotalEntries"] == 3

    # Direct database connection without trigger firing (or test modification attempt)
    # The trigger blocks normal UPDATE, demonstrating tampering prevention!
    Connection = sqlite3.connect(TempDb)
    with pytest.raises((sqlite3.OperationalError, sqlite3.IntegrityError)):
        Connection.execute("UPDATE AuditLog SET ActorUsername = 'malicious_user' WHERE LogId = 2")
    Connection.close()


def test_FR1_SupersededConsentIsIgnoredAndOrderDoesNotMatter():
    # FR-1: after re-consent, only the ACTIVE (newest) version counts, whatever order rows arrive in
    Consents = [
        {"Purpose": "survey-analysis", "Status": "SUPERSEDED", "ConsentVersion": "v1.0"},
        {"Purpose": "survey-analysis", "Status": "ACTIVE", "ConsentVersion": "v2.0"},
    ]
    for Ordering in (Consents, list(reversed(Consents))):
        assert CheckConsent(Ordering, "survey-analysis", RequestedVersion="v2.0")["RuleName"] == "R-CONSENT-VALID"
        assert CheckConsent(Ordering, "survey-analysis", RequestedVersion="v1.0")["RuleName"] == "R-VERSION-MISMATCH"


def test_FR1_OnlySupersededConsentMeansNoConsent():
    Consents = [{"Purpose": "survey-analysis", "Status": "SUPERSEDED", "ConsentVersion": "v1.0"}]
    assert CheckConsent(Consents, "survey-analysis", RequestedVersion="v1.0")["RuleName"] == "R-NO-CONSENT"


def test_T1_ReconsentAfterWithdrawalIsAllowed():
    # Withdrawn then re-consented: the active consent wins regardless of order
    Consents = [
        {"Purpose": "survey-analysis", "Status": "WITHDRAWN", "ConsentVersion": "v1.0", "WithdrawnAt": "2026-11-01"},
        {"Purpose": "survey-analysis", "Status": "ACTIVE", "ConsentVersion": "v1.0"},
    ]
    for Ordering in (Consents, list(reversed(Consents))):
        assert CheckConsent(Ordering, "survey-analysis", RequestedVersion="v1.0")["Decision"] == "ALLOW"
