"""
End-to-end workflow tests: pages follow the same permission table as the API.
"""

from tests.conftest import LoginAs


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
