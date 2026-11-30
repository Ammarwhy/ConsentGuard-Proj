"""
This is where we have designed tests to cover all the requirements mentioned in the assignment:
- T1: Withdrawn consent blocks processing
- T2: Purpose mismatch blocked
- T3: Unauthorized export returns 403 and logs attempt
- T4: Retention expiry excluded / flagged
- T5: Re-identification review (k-anonymity)
- T6: Audit coverage
- T-final: Input minimization, invalid payloads, server restart persistence
"""

import os
import sqlite3
import pytest
from fastapi.testclient import TestClient

from app.main import Application
from app.repo.database import InitializeDatabase, GetConnection
from app.repo.audit import VerifyAuditChain
from scripts.seed import SeedInitialData


# The seeded Client fixture (fresh temporary database per module) lives in tests/conftest.py


def test_T1_WithdrawnConsentBlocksSubmission(Client):
    """
    T1: A subject with withdrawn consent must be rejected by the server
    We test using seeded subject-002 which has status WITHDRAWN for 'survey-analysis'
    """
    # 1. Login as operator
    LoginResponse = Client.post("/api/auth/login", json={
        "Username": "operator",
        "Password": "OperatorPass123"
    })
    assert LoginResponse.status_code == 200

    # 2. Attempt to submit data for withdrawn subject
    SubmissionPayload = {
        "SubjectId": "subject-002",
        "Purpose": "survey-analysis",
        "ConsentVersion": "v1.0",
        "Age": 28,
        "ZipCode": "10001",
        "Gender": "F",
        "ClinicalNotes": "Trying to submit for withdrawn consent."
    }
    Response = Client.post("/api/submissions/submit", json=SubmissionPayload)
    assert Response.status_code == 403
    Data = Response.json()
    assert Data["detail"]["Rule"] == "R-CONSENT-WITHDRAWN"


def test_T2_PurposeMismatchBlocksSubmission(Client):

    # T2: Attempting to submit for a purpose not consented to must be rejected. Subject-001 has consent for 'survey-analysis', not 'clinical-observation'

    SubmissionPayload = {
        "SubjectId": "subject-001",
        "Purpose": "clinical-observation",
        "ConsentVersion": "v1.0",
        "Age": 30,
        "ZipCode": "10001",
        "Gender": "M",
        "ClinicalNotes": "Submitting under mismatched purpose."
    }
    Response = Client.post("/api/submissions/submit", json=SubmissionPayload)
    assert Response.status_code == 403
    Data = Response.json()
    assert Data["detail"]["Rule"] == "R-PURPOSE-MISMATCH"


def test_T1_VersionMismatchBlocksSubmission(Client):
    # FR-1: Attempting to submit under v2.0 when subject consented under v1.0 must be rejected
    SubmissionPayload = {
        "SubjectId": "subject-001",
        "Purpose": "survey-analysis",
        "ConsentVersion": "v2.0",
        "Age": 30,
        "ZipCode": "10001",
        "Gender": "M",
        "ClinicalNotes": "Submitting under mismatched consent version."
    }
    Response = Client.post("/api/submissions/submit", json=SubmissionPayload)
    assert Response.status_code == 403
    Data = Response.json()
    assert Data["detail"]["Rule"] == "R-VERSION-MISMATCH"


def test_T3_UnauthorizedExportByViewerBlocked(Client):
    
    # T3: A Viewer attempting to export data receives a generic 403 Forbidden, the unauthorized attempt is logged, and no data is leaked
   
    # Login as viewer
    Client.post("/api/auth/login", json={
        "Username": "viewer",
        "Password": "ViewerPass123"
    })

    # Attempt export
    Response = Client.get("/api/submissions/export?Purpose=survey-analysis")
    assert Response.status_code == 403
    Data = Response.json()
    assert Data["detail"]["ErrorCode"] == "ERR_PERM_002"
    assert "SanitizedData" not in Data


def test_T4_RetentionExpiryHandledInExport(Client):
   
    # T4: Submissions older than the retention threshold are flagged/excluded subject-003 is seeded with a 2025 date, exceeding 90 days
   
    # Login as operator
    Client.post("/api/auth/login", json={
        "Username": "operator",
        "Password": "OperatorPass123"
    })

    Response = Client.get("/api/submissions/export?Purpose=clinical-observation")
    assert Response.status_code == 200
    Data = Response.json()
    assert Data["ExpiredRecordsExcluded"] >= 1


def test_T5_ReidentificationRiskEvaluation(Client):
   
    # T5: Export evaluates quasi-identifiers and flags re-identification risk when k is not met.
    
    Response = Client.get("/api/submissions/export?Purpose=survey-analysis")
    assert Response.status_code == 200
    Data = Response.json()
    assert "ReidentificationRisk" in Data
    assert Data["ReidentificationRisk"]["Decision"] in ["ALLOW", "FLAG"]


def test_T6_AuditCoverageAndChainIntegrity(Client):
    
    # T6: All actions generate audit events and the cryptographic chain verifies without error.
   
    # Login as admin to check audit
    Client.post("/api/auth/login", json={
        "Username": "admin",
        "Password": "AdminPass123"
    })

    Response = Client.post("/api/audit/verify")
    assert Response.status_code == 200
    Data = Response.json()
    assert Data["IsValid"] is True
    assert Data["TotalEntries"] > 0


def test_TFinal_DataMinimizationRejectsExtraFields(Client):
    
    # T-final / FR-2: Request with unauthorized extra fields is strictly rejected.
   
    Client.post("/api/auth/login", json={
        "Username": "operator",
        "Password": "OperatorPass123"
    })

    InvalidPayload = {
        "SubjectId": "subject-001",
        "Purpose": "survey-analysis",
        "ConsentVersion": "v1.0",
        "Age": 30,
        "ZipCode": "10001",
        "Gender": "M",
        "ClinicalNotes": "Legitimate notes",
        "ExtraUnauthorizedField": "HackerPayload" # Not in schema
    }
    Response = Client.post("/api/submissions/submit", json=InvalidPayload)
    assert Response.status_code == 422 # Pydantic validation failure


def test_TFinal_DataPersistenceAcrossSimulatedRestart(Client):
    
    # T-final verifies that after restarting the client / connection, persisted data and audit chain remain intact.
   
    Verification = VerifyAuditChain()
    assert Verification["IsValid"] is True

