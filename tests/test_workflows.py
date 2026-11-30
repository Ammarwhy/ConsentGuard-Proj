"""
End-to-end workflow tests that double as evidence for the report and demo:
- the demo import file produces the documented per-row results (FR-2, H6)
- the proposal's illustrative example: an admin changes a threshold, the same export gives a new result,
  and both the result and the configuration change are traceable (decision history + audit log)
"""

import json
from pathlib import Path

from tests.conftest import LoginAs

FixturesFolder = Path(__file__).resolve().parent.parent / "fixtures"


def test_DemoImportFileProducesDocumentedResults(FreshClient):
    LoginAs(FreshClient, "operator")
    FilePath = FixturesFolder / "import_sample.json"
    with open(FilePath, "rb") as Handle:
        Response = FreshClient.post("/api/submissions/import", files={"File": (FilePath.name, Handle, "application/json")})
    assert Response.status_code == 200
    Result = Response.json()
    assert [Row["Status"] for Row in Result["Rows"]] == ["ACCEPTED", "DENIED", "DUPLICATE", "INVALID"]
    assert Result["Rows"][1]["Rule"] == "R-CONSENT-WITHDRAWN"
    InvalidFields = {Problem["Field"] for Problem in Result["Rows"][3]["Errors"]}
    assert {"ZipCode", "Ssn"} <= InvalidFields
    # Rejected values are never echoed back
    assert "000-00-0000" not in Response.text


def test_ThresholdChangeIsTraceableAndChangesTheExportResult(FreshClient):
    LoginAs(FreshClient, "operator")
    Before = FreshClient.get("/api/submissions/export", params={"Purpose": "survey-analysis"}).json()
    assert Before["ReidentificationRisk"]["Decision"] == "ALLOW"  # three seeded records share one group, k=3

    LoginAs(FreshClient, "admin")
    Update = FreshClient.post("/api/config/update", json={"KThreshold": 4})
    assert Update.status_code == 200
    assert Update.json()["UpdatedSettings"]["KThreshold"] == {"From": "3", "To": 4}

    LoginAs(FreshClient, "operator")
    After = FreshClient.get("/api/submissions/export", params={"Purpose": "survey-analysis"}).json()
    assert After["ReidentificationRisk"]["Decision"] == "FLAG"
    assert After["Policy"]["KThreshold"] == 4
    assert After["SuppressedCount"] == 3 and After["TotalRecords"] == 0

    # Both results are in the decision history with the threshold that produced them
    Decisions = FreshClient.get("/api/decisions", params={"ActionType": "EXPORT"}).json()["Decisions"]
    assert [Item["Evidence"]["KThreshold"] for Item in Decisions[:2]] == [4, 3]
    assert Decisions[0]["Severity"] == "MEDIUM"

    # The configuration change is in the audit log with old and new values, and the chain is intact
    LoginAs(FreshClient, "admin")
    Logs = FreshClient.get("/api/audit/logs").json()["AuditLogs"]
    ConfigEvents = [Item for Item in Logs if Item["ActionType"] == "CONFIG_UPDATE"]
    assert ConfigEvents and json.loads(ConfigEvents[0]["DetailsJson"])["Changes"]["KThreshold"]["To"] == 4
    assert FreshClient.post("/api/audit/verify").json()["IsValid"] is True


def test_EveryProtectedEndpointRejectsAnonymousAndUnderprivilegedUsers(FreshClient):
    FreshClient.cookies.clear()
    for Method, Path in (("get", "/api/submissions/list"), ("get", "/api/decisions"), ("get", "/api/audit/logs")):
        assert getattr(FreshClient, Method)(Path).status_code == 401

    LoginAs(FreshClient, "viewer")
    Forbidden = [
        ("get", "/api/submissions/export?Purpose=survey-analysis", None),
        ("get", "/api/decisions", None),
        ("get", "/api/audit/logs", None),
        ("get", "/api/config", None),
        ("post", "/api/consent/agree", {"SubjectId": "subject-950", "ConsentVersion": "v1.0", "Purpose": "survey-analysis"}),
        ("post", "/api/retention/purge", {"Confirm": True}),
    ]
    for Method, Path, Body in Forbidden:
        Response = getattr(FreshClient, Method)(Path, json=Body) if Body else getattr(FreshClient, Method)(Path)
        assert Response.status_code == 403, Path
        assert Response.json()["detail"] == {"ErrorCode": "ERR_PERM_002", "Message": "Forbidden. Insufficient permissions."}


def test_TFinal_OversizedFieldIsRejectedWithoutEchoingIt(FreshClient):
    LoginAs(FreshClient, "operator")
    Payload = {"SubjectId": "subject-001", "Purpose": "survey-analysis", "ConsentVersion": "v1.0",
               "Age": 30, "ZipCode": "10001", "Gender": "M", "ClinicalNotes": "Z" * 1001}
    Response = FreshClient.post("/api/submissions/submit", json=Payload)
    assert Response.status_code == 422
    Detail = Response.json()["detail"]
    assert Detail["ErrorCode"] == "ERR_VALIDATION"
    assert Detail["Fields"][0]["Field"] == "ClinicalNotes"
    assert "Z" * 50 not in Response.text


def test_TFinal_SafeFailureHidesInternalDetails(FreshClient, monkeypatch):
    import app.api.routes as Routes

    def BrokenDatabase(*Args, **Kwargs):
        raise RuntimeError("internal path C:/secret/db and stack details")

    LoginAs(FreshClient, "viewer")
    monkeypatch.setattr(Routes, "DbSession", BrokenDatabase)
    Response = FreshClient.get("/api/submissions/list")
    assert Response.status_code == 500
    assert Response.json() == {"ErrorCode": "ERR_INTERNAL_500", "Message": "An internal server error occurred."}
    assert "secret" not in Response.text and "Traceback" not in Response.text


def test_TFinal_DataAndAuditChainSurviveARestart(FreshClient):
    from app.main import Application
    from tests.conftest import CsrfTestClient

    LoginAs(FreshClient, "operator")
    Payload = {"SubjectId": "subject-004", "Purpose": "survey-analysis", "ConsentVersion": "v1.0",
               "Age": 30, "ZipCode": "10001", "Gender": "M", "ClinicalNotes": "Before restart."}
    Pseudonym = FreshClient.post("/api/submissions/submit", json=Payload).json()["PseudonymId"]

    # A new client runs the app's startup again (schema check / upgrade) against the same database file
    with CsrfTestClient(Application) as Restarted:
        LoginAs(Restarted, "admin")
        Listed = Restarted.get("/api/submissions/list").json()["Submissions"]
        assert Pseudonym in [Item["PseudonymId"] for Item in Listed]
        assert Restarted.post("/api/audit/verify").json()["IsValid"] is True
        # The duplicate guard still works after the restart
        LoginAs(Restarted, "operator")
        assert Restarted.post("/api/submissions/submit", json=Payload).status_code == 409


def test_PagesFollowThePermissionTable(FreshClient):
    # Anonymous users are sent to the login page
    FreshClient.cookies.clear()
    Response = FreshClient.get("/audit", follow_redirects=False)
    assert Response.status_code == 303 and Response.headers["location"] == "/login"

    # A viewer only sees the pages they can use, and gets a 403 page for the others
    LoginAs(FreshClient, "viewer")
    Dashboard = FreshClient.get("/dashboard")
    assert Dashboard.status_code == 200
    assert 'href="/consent"' not in Dashboard.text and 'href="/audit"' not in Dashboard.text
    assert "Sanitized Export" not in Dashboard.text
    for Page in ("/consent", "/submit", "/audit"):
        assert FreshClient.get(Page).status_code == 403, Page

    # An operator has consent and submit, but not the audit page
    LoginAs(FreshClient, "operator")
    assert FreshClient.get("/consent").status_code == 200
    assert FreshClient.get("/submit").status_code == 200
    assert FreshClient.get("/audit").status_code == 403
    assert "Publish New Consent Version" not in FreshClient.get("/consent").text

    LoginAs(FreshClient, "admin")
    assert 'href="/audit"' in FreshClient.get("/dashboard").text
    assert "Publish New Consent Version" in FreshClient.get("/consent").text
