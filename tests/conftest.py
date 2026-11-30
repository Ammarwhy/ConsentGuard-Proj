"""
Shared pytest setup.

Everything here runs before any test module imports the app, so:
- the app never touches the real consentguard.db (each test module gets its own temporary database),
- tests use throwaway encryption/pseudonym keys instead of the developer's .env,
- rate limits are raised so the normal test flow is not throttled.
"""

import os
import secrets
import tempfile

TestTempDir = tempfile.mkdtemp(prefix="consentguard-tests-")
os.environ["DATABASE_PATH"] = os.path.join(TestTempDir, "default.db")
os.environ["FIELD_ENCRYPTION_KEY"] = secrets.token_hex(32)
os.environ["PSEUDONYM_KEY"] = secrets.token_hex(32)
os.environ["LOGIN_RATE_LIMIT"] = "1000/minute"
os.environ["SENSITIVE_RATE_LIMIT"] = "1000/minute"
# Make sure a developer's local .env file is never loaded during tests
os.environ["CONSENTGUARD_ENV_FILE"] = os.path.join(TestTempDir, "no-such.env")

import pytest
from fastapi.testclient import TestClient

from app import config
from app.main import Application
from scripts.seed import SeedInitialData

CsrfCookieName = "ConsentGuardCsrf"

DemoPasswords = {
    "admin": "AdminPass123",
    "operator": "OperatorPass123",
    "viewer": "ViewerPass123",
}


class CsrfTestClient(TestClient):
    """TestClient that behaves like the browser UI: it copies the CSRF cookie into the X-CSRF-Token header.
    A test can still send a wrong token by passing its own X-CSRF-Token header."""

    def request(self, method, url, *args, **kwargs):
        if method.upper() in ("POST", "PUT", "PATCH", "DELETE"):
            Token = self.cookies.get(CsrfCookieName)
            if Token:
                Headers = dict(kwargs.pop("headers", None) or {})
                Headers.setdefault("X-CSRF-Token", Token)
                kwargs["headers"] = Headers
        return super().request(method, url, *args, **kwargs)


def UseFreshDatabase(DbPath):
    """Points the app at a new database file, seeds it, and returns the previous path."""
    PreviousPath = config.DatabasePath
    config.DatabasePath = str(DbPath)
    SeedInitialData()
    return PreviousPath


def LoginAs(Client, Username):
    Client.cookies.clear()
    Response = Client.post("/api/auth/login", json={"Username": Username, "Password": DemoPasswords[Username]})
    assert Response.status_code == 200, Response.text
    return Response


@pytest.fixture(scope="module")
def Client(tmp_path_factory):
    """One seeded database and client per test module."""
    PreviousPath = UseFreshDatabase(tmp_path_factory.mktemp("db") / "module.db")
    with CsrfTestClient(Application) as TestCli:
        yield TestCli
    config.DatabasePath = PreviousPath


@pytest.fixture()
def FreshClient(tmp_path):
    """A seeded database and client for a single test (for tests that change or could break shared state)."""
    PreviousPath = UseFreshDatabase(tmp_path / "fresh.db")
    with CsrfTestClient(Application, raise_server_exceptions=False) as TestCli:
        yield TestCli
    config.DatabasePath = PreviousPath
