"""
Regression tests for the code-review findings (R1-R8, see BUG_LIST.md).
Each test reproduces the failure scenario from the review and checks it no longer happens.
"""

import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from app import config
from app.engine.rules import CheckConsent
from app.repo.database import DbSession, InitializeDatabase
from tests.conftest import CsrfTestClient, LoginAs

Submission = {"SubjectId": "subject-001", "Purpose": "survey-analysis", "ConsentVersion": "v1.0",
              "Age": 30, "ZipCode": "10001", "Gender": "M", "ClinicalNotes": "Review fix test."}


# R1: oversized bodies are refused before they are parsed (not after spooling the whole upload)

def test_R1_OversizedImportIsRefusedFromContentLengthBeforeParsing(FreshClient):
    LoginAs(FreshClient, "operator")
    Huge = b"{" + b" " * (2 * 1024 * 1024) + b"}"
    Response = FreshClient.post("/api/submissions/import", files={"File": ("big.json", Huge, "application/json")})
    assert Response.status_code == 413
    assert Response.json()["detail"]["ErrorCode"] == "ERR_BODY_TOO_LARGE"


def test_R1_ChunkedBodyWithoutLengthIsCutOffWhileStreaming(FreshClient):
    LoginAs(FreshClient, "operator")

    def Chunks():
        for _ in range(64):
            yield b"x" * 4096  # 256 KB in total, no Content-Length header

    Response = FreshClient.post("/api/consent/agree", content=Chunks(), headers={"Content-Type": "application/json"})
    assert Response.status_code == 413
    assert Response.json()["detail"]["ErrorCode"] == "ERR_BODY_TOO_LARGE"


def test_R1_NormalRequestsStillWork(FreshClient):
    LoginAs(FreshClient, "operator")
    assert FreshClient.post("/api/submissions/submit", json=Submission).status_code == 200


# R2: a withdrawal that commits during a submission must not let the submission through

def test_R2_SubmissionWaitsForAConcurrentWithdrawal(FreshClient):
    LoginAs(FreshClient, "operator")
    WithdrawalHoldsLock = threading.Event()

    def SlowWithdrawal():
        Connection = sqlite3.connect(config.DatabasePath, timeout=10)
        Connection.isolation_level = None
        Connection.execute("BEGIN IMMEDIATE")
        Connection.execute(
            "UPDATE Consents SET Status = 'WITHDRAWN', WithdrawnAt = '2026-11-30T00:00:00+00:00' "
            "WHERE SubjectId = 'subject-001' AND Status = 'ACTIVE'"
        )
        WithdrawalHoldsLock.set()
        time.sleep(0.5)  # the submission arrives while the withdrawal is still in progress
        Connection.execute("COMMIT")
        Connection.close()

    Worker = threading.Thread(target=SlowWithdrawal)
    Worker.start()
    WithdrawalHoldsLock.wait()
    Response = FreshClient.post("/api/submissions/submit", json=dict(Submission, ClinicalNotes="Racing a withdrawal."))
    Worker.join()
    assert Response.status_code == 403
    assert Response.json()["detail"]["Rule"] == "R-CONSENT-WITHDRAWN"


# R3: legacy databases with several ACTIVE consents use the newest one

def test_R3_EngineUsesTheNewestActiveConsent():
    Older = {"ConsentRecordId": 3, "Purpose": "survey-analysis", "Status": "ACTIVE", "ConsentVersion": "v1.0", "ConsentedAt": "2026-06-01T00:00:00+00:00"}
    Newer = {"ConsentRecordId": 9, "Purpose": "survey-analysis", "Status": "ACTIVE", "ConsentVersion": "v2.0", "ConsentedAt": "2026-10-01T00:00:00+00:00"}
    for Ordering in ([Older, Newer], [Newer, Older]):
        assert CheckConsent(Ordering, "survey-analysis", "v2.0")["RuleName"] == "R-CONSENT-VALID"
        assert CheckConsent(Ordering, "survey-analysis", "v1.0")["RuleName"] == "R-VERSION-MISMATCH"


def test_R3_SchemaUpgradeSupersedesOlderDuplicateActiveConsents(FreshClient):
    with DbSession() as Connection:
        Connection.execute(
            "INSERT INTO Consents (SubjectId, ConsentVersion, Purpose, Status, ConsentedAt) "
            "VALUES ('subject-001', 'v2.0', 'survey-analysis', 'ACTIVE', '2026-10-01T00:00:00+00:00')"
        )  # legacy state: subject-001 now has two ACTIVE survey consents (v1.0 and v2.0)
    InitializeDatabase()
    with DbSession() as Connection:
        Active = Connection.execute(
            "SELECT ConsentVersion FROM Consents WHERE SubjectId = 'subject-001' AND Purpose = 'survey-analysis' AND Status = 'ACTIVE'"
        ).fetchall()
    assert [Row["ConsentVersion"] for Row in Active] == ["v2.0"]
    LoginAs(FreshClient, "operator")
    assert FreshClient.post("/api/submissions/submit", json=dict(Submission, ConsentVersion="v2.0")).status_code == 200


# R4: parallel wrong-password requests cannot exceed the lockout threshold

def test_R4_ParallelGuessesStopAtTheLockoutThreshold(FreshClient):
    from app.main import Application

    def Guess(_):
        with CsrfTestClient(Application) as Client:
            return Client.post("/api/auth/login", json={"Username": "admin", "Password": "wrong-password"}).status_code

    with ThreadPoolExecutor(max_workers=10) as Pool:
        Statuses = list(Pool.map(Guess, range(10)))
    # Exactly LOCKOUT_THRESHOLD (5) passwords are verified; every other attempt is refused as locked
    assert Statuses.count(401) == config.Settings.LOCKOUT_THRESHOLD
    assert Statuses.count(429) == 10 - config.Settings.LOCKOUT_THRESHOLD


# R5: genuine repeat observations after the duplicate window are accepted

def test_R5_SameValuesAfterTheDuplicateWindowAreAccepted(FreshClient):
    LoginAs(FreshClient, "operator")
    Weekly = dict(Submission, ClinicalNotes="No change.")
    assert FreshClient.post("/api/submissions/submit", json=Weekly).status_code == 200
    assert FreshClient.post("/api/submissions/submit", json=Weekly).status_code == 409  # same day: duplicate
    with DbSession() as Connection:  # pretend the first one was a week ago
        Connection.execute("UPDATE Submissions SET SubmittedAt = '2026-01-01T00:00:00+00:00' WHERE SubmissionId = (SELECT MAX(SubmissionId) FROM Submissions)")
    assert FreshClient.post("/api/submissions/submit", json=Weekly).status_code == 200


# R8: re-running the seed does not bring back erased data

def test_R8_ReseedingDoesNotResurrectErasedSubjects(FreshClient):
    from scripts.seed import SeedInitialData

    LoginAs(FreshClient, "admin")
    Erased = FreshClient.post("/api/subjects/erase", json={"SubjectId": "subject-004", "Confirm": True}).json()["PseudonymId"]
    SeedInitialData()
    Listed = FreshClient.get("/api/submissions/list").json()["Submissions"]
    assert Erased not in [Item["PseudonymId"] for Item in Listed]
