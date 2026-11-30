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


# R3: legacy databases with several ACTIVE consents use the newest one

def test_R3_EngineUsesTheNewestActiveConsent():
    Older = {"ConsentRecordId": 3, "Purpose": "survey-analysis", "Status": "ACTIVE", "ConsentVersion": "v1.0", "ConsentedAt": "2026-06-01T00:00:00+00:00"}
    Newer = {"ConsentRecordId": 9, "Purpose": "survey-analysis", "Status": "ACTIVE", "ConsentVersion": "v2.0", "ConsentedAt": "2026-10-01T00:00:00+00:00"}
    for Ordering in ([Older, Newer], [Newer, Older]):
        assert CheckConsent(Ordering, "survey-analysis", "v2.0")["RuleName"] == "R-CONSENT-VALID"
        assert CheckConsent(Ordering, "survey-analysis", "v1.0")["RuleName"] == "R-VERSION-MISMATCH"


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
