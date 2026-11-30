"""
ConsentGuard evaluation: every number printed here is measured, not hard-coded.

1. Automated tests and line coverage (pytest + pytest-cov)
2. Detection quality of the policy engine on labelled cases: TP / FP / FN / TN, precision, recall
3. Decision latency: p50 / p95 for the engine alone and for real API requests
4. Audit chain integrity after the run

Runs against a temporary database with throwaway keys, so it never touches consentguard.db.
Usage:  python scripts/run_eval.py            (print results)
        python scripts/run_eval.py --save     (also write docs/evidence/eval_results.json)
"""

import json
import os
import re
import secrets
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

RepoRoot = Path(__file__).resolve().parent.parent
WorkFolder = tempfile.mkdtemp(prefix="consentguard-eval-")

# Isolated environment: temp database, throwaway keys, no .env, no rate limiting during the benchmark
os.environ.update({
    "DATABASE_PATH": os.path.join(WorkFolder, "eval.db"),
    "FIELD_ENCRYPTION_KEY": secrets.token_hex(32),
    "PSEUDONYM_KEY": secrets.token_hex(32),
    "CONSENTGUARD_ENV_FILE": os.path.join(WorkFolder, "none.env"),
    "LOGIN_RATE_LIMIT": "100000/minute",
    "SENSITIVE_RATE_LIMIT": "100000/minute",
})
sys.path.insert(0, str(RepoRoot))

from app.engine.rules import (  # noqa: E402  (imports must follow the environment setup)
    AssessReidentificationRisk,
    CheckConsent,
    CheckRetention,
    CheckRolePermission,
)


def Percentile(Values, Fraction):
    Ordered = sorted(Values)
    return Ordered[min(len(Ordered) - 1, int(round(Fraction * (len(Ordered) - 1))))]


def DaysAgo(Days):
    return (datetime.now(timezone.utc) - timedelta(days=Days)).isoformat()


# ------------------------------------------------------------------ 1. tests and coverage

def RunTestsWithCoverage():
    CoverageFile = os.path.join(WorkFolder, "coverage.json")
    Command = [sys.executable, "-m", "pytest", "-q", "-p", "no:warnings", "--cov=app",
               f"--cov-report=json:{CoverageFile}", "--cov-report=", "tests/"]
    Result = subprocess.run(Command, cwd=str(RepoRoot), capture_output=True, text=True, env={**os.environ, "PYTHONPATH": str(RepoRoot)})
    Summary = Result.stdout.strip().splitlines()[-1] if Result.stdout.strip() else Result.stderr.strip()[-300:]
    Counts = {Word: int(Number) for Number, Word in re.findall(r"(\d+) (passed|failed|xfailed|xpassed|error)", Summary)}
    Coverage = None
    if os.path.exists(CoverageFile):
        with open(CoverageFile, encoding="utf-8") as Handle:
            Coverage = round(json.load(Handle)["totals"]["percent_covered"], 1)
    Executed = Counts.get("passed", 0) + Counts.get("failed", 0) + Counts.get("error", 0)
    return {
        "Summary": Summary,
        "Passed": Counts.get("passed", 0),
        "Failed": Counts.get("failed", 0) + Counts.get("error", 0),
        "PassRatePercent": round(100.0 * Counts.get("passed", 0) / Executed, 1) if Executed else 0.0,
        "LineCoveragePercent": Coverage,
    }


# ------------------------------------------------------------------ 2. labelled detection cases

def Consent(Status, Version="v1.0", Purpose="survey-analysis", WithdrawnAt=None):
    return {"Purpose": Purpose, "Status": Status, "ConsentVersion": Version, "WithdrawnAt": WithdrawnAt}


def Group(Size, Age=30, Zip="10001", Gender="M"):
    return [{"Age": Age, "ZipCode": Zip, "Gender": Gender}] * Size


Qi = ["Age", "ZipCode", "Gender"]

# (case name, evaluation, expected: True = a violation the engine must catch, False = must be allowed)
LabelledCases = [
    ("T1 withdrawn consent", lambda: CheckConsent([Consent("WITHDRAWN", WithdrawnAt="2026-11-01")], "survey-analysis", "v1.0"), True),
    ("T1 re-consent after withdrawal", lambda: CheckConsent([Consent("WITHDRAWN", WithdrawnAt="2026-11-01"), Consent("ACTIVE")], "survey-analysis", "v1.0"), False),
    ("T2 purpose mismatch", lambda: CheckConsent([Consent("ACTIVE")], "clinical-observation", "v1.0"), True),
    ("T2 matching purpose", lambda: CheckConsent([Consent("ACTIVE")], "survey-analysis", "v1.0"), False),
    ("FR-1 version mismatch", lambda: CheckConsent([Consent("ACTIVE", "v1.0")], "survey-analysis", "v2.0"), True),
    ("FR-1 superseded version only", lambda: CheckConsent([Consent("SUPERSEDED", "v1.0")], "survey-analysis", "v1.0"), True),
    ("FR-1 current version after re-consent", lambda: CheckConsent([Consent("SUPERSEDED", "v1.0"), Consent("ACTIVE", "v2.0")], "survey-analysis", "v2.0"), False),
    ("No consent at all", lambda: CheckConsent([], "survey-analysis", "v1.0"), True),
    ("T3 viewer export", lambda: CheckRolePermission("Viewer", "EXPORT"), True),
    ("T3 operator delete", lambda: CheckRolePermission("Operator", "DELETE"), True),
    ("T3 unknown role", lambda: CheckRolePermission("Intruder", "VIEW"), True),
    ("T3 operator export", lambda: CheckRolePermission("Operator", "EXPORT"), False),
    ("T3 admin audit", lambda: CheckRolePermission("Admin", "AUDIT"), False),
    ("T4 record 400 days old", lambda: CheckRetention(DaysAgo(400), 90), True),
    ("T4 record 91 days old (just over)", lambda: CheckRetention(DaysAgo(91), 90), True),
    ("T4 record 89 days old (just under)", lambda: CheckRetention(DaysAgo(89), 90), False),
    ("T4 record 10 days old", lambda: CheckRetention(DaysAgo(10), 90), False),
    ("T5 unique quasi-identifiers", lambda: AssessReidentificationRisk(Group(3) + Group(1, Age=77), Qi, 3), True),
    ("T5 group of k-1", lambda: AssessReidentificationRisk(Group(2), Qi, 3), True),
    ("T5 group exactly k", lambda: AssessReidentificationRisk(Group(3), Qi, 3), False),
    ("T5 two safe groups", lambda: AssessReidentificationRisk(Group(4) + Group(5, Zip="20002"), Qi, 3), False),
]


def EvaluateDetection():
    Counts = {"TP": 0, "FP": 0, "FN": 0, "TN": 0}
    Mistakes = []
    for Name, Evaluate, IsViolation in LabelledCases:
        Flagged = Evaluate()["Decision"] in ("DENY", "FLAG")
        Key = ("TP" if Flagged else "FN") if IsViolation else ("FP" if Flagged else "TN")
        Counts[Key] += 1
        if Key in ("FP", "FN"):
            Mistakes.append(f"{Key}: {Name}")
    Precision = Counts["TP"] / (Counts["TP"] + Counts["FP"]) if (Counts["TP"] + Counts["FP"]) else 1.0
    Recall = Counts["TP"] / (Counts["TP"] + Counts["FN"]) if (Counts["TP"] + Counts["FN"]) else 1.0
    return {"Cases": len(LabelledCases), **Counts, "Precision": round(Precision, 3), "Recall": round(Recall, 3), "Mistakes": Mistakes}


# ------------------------------------------------------------------ 3. latency

def MeasureEngineLatency(Iterations=500):
    Samples = []
    Consents = [Consent("ACTIVE")]
    Records = Group(3) + Group(3, Zip="20002")
    for _ in range(Iterations):
        Start = time.perf_counter()
        CheckConsent(Consents, "survey-analysis", "v1.0")
        CheckRetention(DaysAgo(10), 90)
        AssessReidentificationRisk(Records, Qi, 3)
        CheckRolePermission("Operator", "SUBMIT")
        Samples.append((time.perf_counter() - Start) * 1000.0)
    return {"Iterations": Iterations, "P50Ms": round(statistics.median(Samples), 3), "P95Ms": round(Percentile(Samples, 0.95), 3)}


def MeasureApiLatency(Iterations=100):
    from fastapi.testclient import TestClient
    from app.main import Application
    from app.repo.audit import VerifyAuditChain
    from scripts.seed import SeedInitialData

    SeedInitialData()
    Results = {}
    with TestClient(Application) as Client:
        Client.post("/api/auth/login", json={"Username": "operator", "Password": "OperatorPass123"})
        Headers = {"X-CSRF-Token": Client.cookies.get("ConsentGuardCsrf")}

        def Time(Label, Call):
            Samples = []
            for Index in range(Iterations):
                Start = time.perf_counter()
                Response = Call(Index)
                Samples.append((time.perf_counter() - Start) * 1000.0)
                if Response.status_code not in (200, 403):
                    raise RuntimeError(f"{Label}: unexpected HTTP {Response.status_code}")
            Results[Label] = {"Requests": Iterations, "P50Ms": round(statistics.median(Samples), 2), "P95Ms": round(Percentile(Samples, 0.95), 2)}

        Submission = {"SubjectId": "subject-001", "Purpose": "survey-analysis", "ConsentVersion": "v1.0",
                      "Age": 30, "ZipCode": "10001", "Gender": "M"}
        Time("SubmitAccepted", lambda Index: Client.post("/api/submissions/submit", headers=Headers,
                                                         json=dict(Submission, ClinicalNotes=f"Benchmark note {Index}")))
        Time("SubmitDeniedWithdrawn", lambda Index: Client.post("/api/submissions/submit", headers=Headers,
                                                                json=dict(Submission, SubjectId="subject-002", ClinicalNotes=f"Denied {Index}")))
        Time("Export", lambda Index: Client.get("/api/submissions/export", params={"Purpose": "survey-analysis"}))

    Chain = VerifyAuditChain()
    return Results, {"IsValid": Chain["IsValid"], "TotalEntries": Chain["TotalEntries"]}


# ------------------------------------------------------------------ report

def Main():
    Results = {"GeneratedAt": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    print("ConsentGuard Evaluation (all values measured on this run)\n")

    Results["Tests"] = RunTestsWithCoverage()
    Tests = Results["Tests"]
    print("1. Automated tests")
    print(f"   {Tests['Summary']}")
    print(f"   Pass rate: {Tests['PassRatePercent']}% (acceptance criterion: at least 80%)")
    print(f"   Line coverage of app/: {Tests['LineCoveragePercent']}%\n")

    Results["Detection"] = EvaluateDetection()
    Detection = Results["Detection"]
    print("2. Policy engine detection quality on labelled cases")
    print(f"   Cases: {Detection['Cases']}  TP: {Detection['TP']}  FP: {Detection['FP']}  FN: {Detection['FN']}  TN: {Detection['TN']}")
    print(f"   Precision: {Detection['Precision']}  Recall: {Detection['Recall']}")
    for Mistake in Detection["Mistakes"]:
        print(f"   ! {Mistake}")
    print()

    Results["EngineLatency"] = MeasureEngineLatency()
    Engine = Results["EngineLatency"]
    print("3. Decision latency")
    print(f"   Engine (4 rules per decision, {Engine['Iterations']} runs): p50 {Engine['P50Ms']} ms, p95 {Engine['P95Ms']} ms")
    Results["ApiLatency"], Results["AuditChain"] = MeasureApiLatency()
    for Label, Item in Results["ApiLatency"].items():
        print(f"   API {Label} ({Item['Requests']} requests): p50 {Item['P50Ms']} ms, p95 {Item['P95Ms']} ms")
    print()

    Chain = Results["AuditChain"]
    print("4. Audit log integrity after the benchmark")
    print(f"   Chain valid: {Chain['IsValid']}  ({Chain['TotalEntries']} chained events)")

    if "--save" in sys.argv:
        OutputFile = RepoRoot / "docs" / "evidence" / "eval_results.json"
        OutputFile.parent.mkdir(parents=True, exist_ok=True)
        OutputFile.write_text(json.dumps(Results, indent=2), encoding="utf-8")
        print(f"\nSaved results to {OutputFile.relative_to(RepoRoot)}")

    # Non-zero exit if the acceptance bar is not met, so CI can use this script too
    if Tests["PassRatePercent"] < 80 or not Chain["IsValid"]:
        sys.exit(1)


if __name__ == "__main__":
    Main()
