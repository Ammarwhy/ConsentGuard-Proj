"""
Regression tests for every bug in BUG_LIST.md.

Each test asserts the CORRECT behaviour. While a bug is open its test is marked
xfail(strict=True); the marker is removed in the phase that fixes it. Because the
markers are strict, a test that starts passing early also fails the run, so no fix goes unnoticed.
"""

import io
import json
import os
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from app import config
from app.repo.audit import RecordAuditEvent, VerifyAuditChain
from app.repo.database import InitializeDatabase
from tests.conftest import LoginAs

RepoRoot = Path(__file__).resolve().parent.parent


def Open(BugId):
    """Marks a test as a known open bug."""
    return pytest.mark.xfail(strict=True, reason=f"{BugId} not fixed yet")


def ValidSubmission(**Overrides):
    Payload = {
        "SubjectId": "subject-001",
        "Purpose": "survey-analysis",
        "ConsentVersion": "v1.0",
        "Age": 30,
        "ZipCode": "10001",
        "Gender": "M",
        "ClinicalNotes": "Regression test notes.",
    }
    Payload.update(Overrides)
    return Payload


# ---------------------------------------------------------------- Phase 1: critical

def test_C1_InvalidConsentVersionIsRejectedAndDoesNotLockDatabase(FreshClient):
    LoginAs(FreshClient, "operator")
    Bad = FreshClient.post("/api/consent/agree", json={"SubjectId": "subject-901", "ConsentVersion": "v9", "Purpose": "survey-analysis"})
    assert Bad.status_code == 400
    assert Bad.json()["detail"]["ErrorCode"] == "ERR_CONSENT_VERSION"
    # The database must still accept writes afterwards
    Good = FreshClient.post("/api/consent/agree", json={"SubjectId": "subject-902", "ConsentVersion": "v1.0", "Purpose": "survey-analysis"})
    assert Good.status_code == 200


def test_C2_LoginUsernameWithHtmlIsRejected(FreshClient):
    Response = FreshClient.post("/api/auth/login", json={"Username": "<img src=x onerror=alert(1)>", "Password": "whatever1"})
    assert Response.status_code == 422


def test_C2_UiEscapesServerDataBeforeInsertingHtml(FreshClient):
    LoginAs(FreshClient, "admin")
    for Page in ("/audit", "/dashboard", "/submit"):
        Html = FreshClient.get(Page).text
        assert "${Item.ActorUsername}" not in Html
        assert "${Item.ZipCode}" not in Html
        assert "${Detail.Reason" not in Html
    assert "function EscapeHtml" in FreshClient.get("/").text


def test_C3_ConcurrentAuditWritesKeepTheChainValid(tmp_path):
    DbPath = str(tmp_path / "race.db")
    InitializeDatabase(DbPath)
    StartTogether = threading.Barrier(8)
    Errors = []

    def Writer(WorkerId):
        StartTogether.wait()
        for Index in range(25):
            try:
                RecordAuditEvent("worker", "Operator", "RACE_TEST", "ALLOW", {"Worker": WorkerId, "Index": Index}, PathToDb=DbPath)
            except Exception as Error:  # noqa: BLE001 - any failure is a test failure
                Errors.append(Error)

    Threads = [threading.Thread(target=Writer, args=(WorkerId,)) for WorkerId in range(8)]
    for ThreadItem in Threads:
        ThreadItem.start()
    for ThreadItem in Threads:
        ThreadItem.join()

    assert Errors == []
    Result = VerifyAuditChain(DbPath)
    assert Result["IsValid"] is True, Result
    assert Result["TotalEntries"] == 200


# ---------------------------------------------------------------- Phase 2: security controls

def test_H2_PostWithoutValidCsrfTokenIsRejected(FreshClient):
    LoginAs(FreshClient, "operator")
    Response = FreshClient.post(
        "/api/consent/agree",
        json={"SubjectId": "subject-903", "ConsentVersion": "v1.0", "Purpose": "survey-analysis"},
        headers={"X-CSRF-Token": "forged-token"},
    )
    assert Response.status_code == 403
    assert Response.json()["detail"]["ErrorCode"] == "ERR_CSRF_001"


def test_H3_RepeatedFailedLoginsLockTheAccount(FreshClient):
    Statuses = [
        FreshClient.post("/api/auth/login", json={"Username": "admin", "Password": "wrong-password"}).status_code
        for _ in range(6)
    ]
    assert Statuses[:5] == [401] * 5
    assert Statuses[5] == 429
    # Even the right password is refused while the account is locked
    Locked = FreshClient.post("/api/auth/login", json={"Username": "admin", "Password": "AdminPass123"})
    assert Locked.status_code == 429
    assert Locked.json()["detail"]["ErrorCode"] == "ERR_AUTH_LOCKED"


def test_H4_AppRefusesToStartWithoutSecretKeys(tmp_path):
    Env = {Key: Value for Key, Value in os.environ.items() if Key not in ("FIELD_ENCRYPTION_KEY", "PSEUDONYM_KEY")}
    Env["CONSENTGUARD_ENV_FILE"] = str(tmp_path / "missing.env")
    Env["PYTHONPATH"] = str(RepoRoot)
    Result = subprocess.run([sys.executable, "-c", "import app.config"], cwd=str(tmp_path), env=Env, capture_output=True, text=True)
    assert Result.returncode != 0
    assert "FIELD_ENCRYPTION_KEY" in (Result.stderr + Result.stdout)


def test_H4_EnvExampleUsesTheSameNamesAsConfig():
    ExampleKeys = {
        Line.split("=", 1)[0].strip()
        for Line in (RepoRoot / ".env.example").read_text(encoding="utf-8").splitlines()
        if "=" in Line and not Line.strip().startswith("#")
    }
    assert ExampleKeys <= set(config.AppSettings.model_fields)


# The .env a teammate copied from the first commit's .env.example (keys as published there)
LegacyEnvText = (
    "APP_ENV=development\nSECRET_KEY=replace-with-a-random-32-byte-hex-secret-for-sessions\n"
    "FIELD_ENCRYPTION_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"
    "HMAC_PSEUDONYMIZATION_KEY=fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210\n"
    "DATABASE_URL=sqlite:///./consentguard.db\nK_ANONYMITY_THRESHOLD=3\n"
)


def RunConfigImport(tmp_path, EnvText):
    EnvFile = tmp_path / "test.env"
    EnvFile.write_text(EnvText, encoding="utf-8")
    Env = {Key: Value for Key, Value in os.environ.items() if Key not in ("FIELD_ENCRYPTION_KEY", "PSEUDONYM_KEY")}
    Env.update(CONSENTGUARD_ENV_FILE=str(EnvFile), PYTHONPATH=str(RepoRoot))
    return subprocess.run([sys.executable, "-c", "import app.config"], cwd=str(tmp_path), env=Env, capture_output=True, text=True)


def test_H4_LegacyEnvFileGetsAClearExplanation(tmp_path):
    Result = RunConfigImport(tmp_path, LegacyEnvText)
    assert Result.returncode != 0
    assert "copied from the old .env.example" in Result.stderr
    assert "HMAC_PSEUDONYMIZATION_KEY -> PSEUDONYM_KEY" in Result.stderr


def test_H4_KeysPublishedInTheRepositoryAreRejected(tmp_path):
    Renamed = LegacyEnvText.replace("HMAC_PSEUDONYMIZATION_KEY", "PSEUDONYM_KEY")
    Result = RunConfigImport(tmp_path, Renamed)
    assert Result.returncode != 0
    assert "published in the repository" in Result.stderr


@pytest.fixture
def EnvGenerator(tmp_path, monkeypatch):
    from scripts import generate_env
    monkeypatch.setattr(generate_env, "TargetFile", tmp_path / ".env")
    monkeypatch.setattr(generate_env, "BackupFile", tmp_path / ".env.old")
    monkeypatch.setattr(generate_env, "ExampleFile", RepoRoot / ".env.example")
    monkeypatch.setattr(sys, "argv", ["generate_env.py"])
    return generate_env


def test_H4_GeneratorReplacesLegacyEnvAndKeepsABackup(EnvGenerator):
    from app.envcheck import KeyProblems, ReadEnvFile
    EnvGenerator.TargetFile.write_text(LegacyEnvText, encoding="utf-8")
    EnvGenerator.Main()
    assert EnvGenerator.BackupFile.read_text(encoding="utf-8") == LegacyEnvText
    assert KeyProblems(ReadEnvFile(EnvGenerator.TargetFile)) == []


def test_H4_GeneratorKeepsAValidEnv(EnvGenerator):
    EnvGenerator.Main()
    First = EnvGenerator.TargetFile.read_text(encoding="utf-8")
    EnvGenerator.Main()
    assert EnvGenerator.TargetFile.read_text(encoding="utf-8") == First
    assert not EnvGenerator.BackupFile.exists()


def test_L6_DefaultDatabaseLivesInsideTheRepository():
    assert config.BaseDirectory == RepoRoot


# ---------------------------------------------------------------- Phase 3: validation and consent integrity

def test_M1_DuplicateSubmissionIsRejected(FreshClient):
    LoginAs(FreshClient, "operator")
    Payload = ValidSubmission(ClinicalNotes="Duplicate check.")
    assert FreshClient.post("/api/submissions/submit", json=Payload).status_code == 200
    Second = FreshClient.post("/api/submissions/submit", json=Payload)
    assert Second.status_code == 409
    assert Second.json()["detail"]["ErrorCode"] == "ERR_DUPLICATE_SUBMISSION"


def test_M2_SecondActiveConsentForSameVersionIsRejected(FreshClient):
    LoginAs(FreshClient, "operator")
    Response = FreshClient.post("/api/consent/agree", json={"SubjectId": "subject-001", "ConsentVersion": "v1.0", "Purpose": "survey-analysis"})
    assert Response.status_code == 409
    assert Response.json()["detail"]["ErrorCode"] == "ERR_CONSENT_EXISTS"


def test_M2_ReconsentUnderNewVersionSupersedesOldVersion(FreshClient):
    LoginAs(FreshClient, "operator")
    Response = FreshClient.post("/api/consent/agree", json={"SubjectId": "subject-001", "ConsentVersion": "v2.0", "Purpose": "survey-analysis"})
    assert Response.status_code == 200
    assert Response.json()["SupersededVersion"] == "v1.0"
    Old = FreshClient.post("/api/submissions/submit", json=ValidSubmission(ConsentVersion="v1.0", ClinicalNotes="old version"))
    assert Old.status_code == 403
    assert Old.json()["detail"]["Rule"] == "R-VERSION-MISMATCH"
    New = FreshClient.post("/api/submissions/submit", json=ValidSubmission(ConsentVersion="v2.0", ClinicalNotes="new version"))
    assert New.status_code == 200


def test_M3_WithdrawingConsentThatDoesNotExistReturns404(FreshClient):
    LoginAs(FreshClient, "operator")
    Response = FreshClient.post("/api/consent/withdraw", json={"SubjectId": "nobody-here", "Purpose": "survey-analysis"})
    assert Response.status_code == 404
    assert Response.json()["detail"]["ErrorCode"] == "ERR_CONSENT_NOT_FOUND"


def test_M4_ExportRejectsUnknownPurpose(FreshClient):
    LoginAs(FreshClient, "operator")
    assert FreshClient.get("/api/submissions/export", params={"Purpose": "anything'--"}).status_code == 422


def test_M5_ZipCodeWithMarkupIsRejected(FreshClient):
    LoginAs(FreshClient, "operator")
    Response = FreshClient.post("/api/submissions/submit", json=ValidSubmission(ZipCode="<b>x</b>"))
    assert Response.status_code == 422


def test_M6_ConsentVersionsCanBeListedAndAddedByAdmin(FreshClient):
    LoginAs(FreshClient, "operator")
    Listed = FreshClient.get("/api/consent/versions")
    assert Listed.status_code == 200
    assert "v1.0" in [Item["VersionId"] for Item in Listed.json()["Versions"]]
    New = {"VersionId": "v3.0", "Title": "Updated terms", "ContentText": "Updated consent text."}
    assert FreshClient.post("/api/consent/versions", json=New).status_code == 403
    LoginAs(FreshClient, "admin")
    assert FreshClient.post("/api/consent/versions", json=New).status_code == 200


# ---------------------------------------------------------------- Phase 4: functional requirements

def test_H1_AdminCanEraseASubject(FreshClient):
    LoginAs(FreshClient, "viewer")
    assert FreshClient.post("/api/subjects/erase", json={"SubjectId": "subject-001", "Confirm": True}).status_code == 403
    LoginAs(FreshClient, "operator")
    assert FreshClient.post("/api/subjects/erase", json={"SubjectId": "subject-001", "Confirm": True}).status_code == 403

    LoginAs(FreshClient, "admin")
    Before = FreshClient.get("/api/submissions/list").json()["Submissions"]
    Response = FreshClient.post("/api/subjects/erase", json={"SubjectId": "subject-001", "Confirm": True})
    assert Response.status_code == 200
    Erased = Response.json()
    assert Erased["SubmissionsDeleted"] >= 1
    After = FreshClient.get("/api/submissions/list").json()["Submissions"]
    assert Erased["PseudonymId"] not in [Item["PseudonymId"] for Item in After]
    assert len(After) == len(Before) - Erased["SubmissionsDeleted"]
    # Erasure is audited without breaking the chain, and no new processing is allowed
    assert FreshClient.post("/api/audit/verify").json()["IsValid"] is True
    LoginAs(FreshClient, "operator")
    Blocked = FreshClient.post("/api/submissions/submit", json=ValidSubmission(ClinicalNotes="after erase"))
    assert Blocked.status_code == 403


def test_H1_EraseRequiresConfirmation(FreshClient):
    LoginAs(FreshClient, "admin")
    assert FreshClient.post("/api/subjects/erase", json={"SubjectId": "subject-001", "Confirm": False}).status_code == 422


def test_H1_RetentionPurgeDeletesExpiredRecords(FreshClient):
    LoginAs(FreshClient, "admin")
    Response = FreshClient.post("/api/retention/purge", json={"Confirm": True})
    assert Response.status_code == 200
    assert Response.json()["RecordsPurged"] >= 1  # subject-003 is seeded with a 2025 date
    LoginAs(FreshClient, "operator")
    Export = FreshClient.get("/api/submissions/export", params={"Purpose": "clinical-observation"}).json()
    assert Export["ExpiredRecordsExcluded"] == 0


def test_H5_ExportSuppressesRecordsThatFailKAnonymity(FreshClient):
    LoginAs(FreshClient, "operator")
    Unique = ValidSubmission(Age=77, ZipCode="20002", Gender="F", ClinicalNotes="unique quasi-identifiers")
    assert FreshClient.post("/api/submissions/submit", json=Unique).status_code == 200
    Export = FreshClient.get("/api/submissions/export", params={"Purpose": "survey-analysis"}).json()
    assert Export["ReidentificationRisk"]["Decision"] == "FLAG"
    assert Export["SuppressedCount"] >= 1
    assert all(Row["Age"] != 77 for Row in Export["SanitizedData"])


def test_H6_ImportAcceptsAValidJsonFile(FreshClient):
    LoginAs(FreshClient, "operator")
    Body = json.dumps({"Submissions": [ValidSubmission(ClinicalNotes="imported row")]}).encode()
    Response = FreshClient.post("/api/submissions/import", files={"File": ("batch.json", io.BytesIO(Body), "application/json")})
    assert Response.status_code == 200
    assert Response.json()["Accepted"] == 1


def test_H6_ImportRejectsWrongTypeOversizedAndMalformedFiles(FreshClient):
    LoginAs(FreshClient, "operator")
    WrongType = FreshClient.post("/api/submissions/import", files={"File": ("batch.csv", io.BytesIO(b"a,b"), "text/csv")})
    assert WrongType.status_code == 400
    Oversized = FreshClient.post("/api/submissions/import", files={"File": ("big.json", io.BytesIO(b"[" + b" " * 300_000 + b"]"), "application/json")})
    assert Oversized.status_code == 413
    Malformed = FreshClient.post("/api/submissions/import", files={"File": ("bad.json", io.BytesIO(b"{not json"), "application/json")})
    assert Malformed.status_code == 400


def test_M7_ExportDecisionsAreRecordedAndListed(FreshClient):
    LoginAs(FreshClient, "operator")
    FreshClient.get("/api/submissions/export", params={"Purpose": "survey-analysis"})
    Response = FreshClient.get("/api/decisions", params={"ActionType": "EXPORT"})
    assert Response.status_code == 200
    Decisions = Response.json()["Decisions"]
    assert Decisions and Decisions[0]["ActionType"] == "EXPORT"
    assert "RecommendedAction" in Decisions[0]


# ---------------------------------------------------------------- Phase 5: reporting and polish

def test_M10_SanitizedReportDownloadsAsCsv(FreshClient):
    LoginAs(FreshClient, "operator")
    Response = FreshClient.get("/api/submissions/export.csv", params={"Purpose": "survey-analysis"})
    assert Response.status_code == 200
    assert Response.headers["content-type"].startswith("text/csv")
    assert "attachment" in Response.headers["content-disposition"]
    assert Response.text.splitlines()[0].startswith("SubmissionId,PseudonymId")


def test_L4_AppUsesLifespanInsteadOfDeprecatedStartupEvent():
    from app.main import Application
    assert not Application.router.on_startup
