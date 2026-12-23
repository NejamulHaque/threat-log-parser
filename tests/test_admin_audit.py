"""Tests for the administrative security audit center."""

import pytest

from dashboard.app import create_app

TEST_PASSWORD = "synthetic-test-passphrase-123"


@pytest.fixture
def app(tmp_path):

    application = create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "synthetic-test-only-key",
            "DATABASE_PATH": tmp_path / "test.db",
            "REPORT_DIR": tmp_path / "reports",
            "CACHE_PATH": tmp_path / "feed.txt",
            "RATELIMIT_ENABLED": False,
            "SESSION_COOKIE_SECURE": False,
        }
    )

    manager = application.extensions["threatlog_auth"]

    for role in ("admin", "analyst", "viewer"):
        manager.create_user(
            f"test{role}",
            TEST_PASSWORD,
            role=role,
        )

    return application


@pytest.fixture
def audit(app):

    return app.extensions["threatlog_audit"]


def authenticated_client(app, role="admin"):

    client = app.test_client()

    client.get("/login")

    with client.session_transaction() as session:
        token = session["csrf_token"]

    response = client.post(
        "/login",
        data={
            "username": f"test{role}",
            "password": TEST_PASSWORD,
            "csrf_token": token,
        },
    )

    assert response.status_code == 302

    return client


@pytest.fixture
def client(app):

    return authenticated_client(app)


def seed_events(audit):

    audit.log(
        "LOGIN_FAILED",
        username="anonymous",
        outcome="FAILURE",
        message="Synthetic authentication failure.",
    )

    audit.log(
        "ACCESS_DENIED",
        username="testviewer",
        outcome="DENIED",
        message="Synthetic permission violation.",
    )

    audit.log(
        "SCAN_COMPLETED",
        username="testanalyst",
        outcome="SUCCESS",
        message="Synthetic scan completed.",
        metadata={"incident_count": 5},
    )


def test_admin_dashboard(client):

    response = client.get("/admin/audit")

    assert response.status_code == 200

    assert b"Security Audit Center" in response.data


def test_admin_navigation_visible(client):

    response = client.get("/")

    assert b"/admin/audit" in response.data


@pytest.mark.parametrize(
    "role",
    ["analyst", "viewer"],
)
def test_non_admin_dashboard_denied(app, role):

    client = authenticated_client(app, role)

    response = client.get("/admin/audit")

    assert response.status_code == 403


@pytest.mark.parametrize(
    "role",
    ["analyst", "viewer"],
)
def test_non_admin_navigation_hidden(app, role):

    client = authenticated_client(app, role)

    response = client.get("/")

    assert b"/admin/audit" not in response.data


def test_anonymous_dashboard_redirect(app):

    client = app.test_client()

    response = client.get("/admin/audit")

    assert response.status_code == 302


@pytest.mark.parametrize(
    "endpoint",
    [
        "/api/admin/audit/logs",
        "/api/admin/audit/statistics",
    ],
)
def test_anonymous_api_denied(app, endpoint):

    client = app.test_client()

    response = client.get(endpoint)

    assert response.status_code == 401


@pytest.mark.parametrize(
    "role",
    ["analyst", "viewer"],
)
@pytest.mark.parametrize(
    "endpoint",
    [
        "/api/admin/audit/logs",
        "/api/admin/audit/statistics",
    ],
)
def test_non_admin_api_denied(app, role, endpoint):

    client = authenticated_client(app, role)

    response = client.get(endpoint)

    assert response.status_code == 403


def test_audit_statistics(client, audit):

    seed_events(audit)

    response = client.get("/api/admin/audit/statistics")

    assert response.status_code == 200

    data = response.get_json()

    assert data["total_events"] >= 4

    assert data["failed_logins"] == 1

    assert data["access_denied"] == 1


def test_audit_logs(client, audit):

    seed_events(audit)

    response = client.get("/api/admin/audit/logs")

    assert response.status_code == 200

    data = response.get_json()

    assert data["total"] >= 4

    assert isinstance(data["events"], list)


def test_event_filter(client, audit):

    seed_events(audit)

    response = client.get("/api/admin/audit/logs?event_type=SCAN_COMPLETED")

    data = response.get_json()

    assert response.status_code == 200

    assert data["total"] == 1

    assert data["events"][0]["event_type"] == "SCAN_COMPLETED"


def test_severity_filter(client, audit):

    seed_events(audit)

    response = client.get("/api/admin/audit/logs?severity=WARNING")

    data = response.get_json()

    assert response.status_code == 200

    assert data["total"] == 2

    assert all(event["severity"] == "WARNING" for event in data["events"])


def test_username_filter(client, audit):

    seed_events(audit)

    response = client.get("/api/admin/audit/logs?username=testanalyst")

    data = response.get_json()

    assert response.status_code == 200

    assert data["total"] == 1

    assert data["events"][0]["username"] == ("testanalyst")


def test_outcome_filter(client, audit):

    seed_events(audit)

    response = client.get("/api/admin/audit/logs?outcome=DENIED")

    data = response.get_json()

    assert response.status_code == 200

    assert data["total"] == 1


def test_combined_filters(client, audit):

    seed_events(audit)

    response = client.get(
        "/api/admin/audit/logs?severity=WARNING&outcome=DENIED&username=testviewer"
    )

    assert response.status_code == 200

    assert response.get_json()["total"] == 1


def test_pagination(client, audit):

    for _ in range(30):
        audit.log(
            "LOGIN_FAILED",
            outcome="FAILURE",
        )

    response = client.get("/api/admin/audit/logs?page=2&limit=10")

    data = response.get_json()

    assert response.status_code == 200

    assert data["page"] == 2

    assert data["limit"] == 10

    assert len(data["events"]) == 10


def test_page_size_limit(client):

    response = client.get("/api/admin/audit/logs?limit=10000")

    assert response.status_code == 200

    assert response.get_json()["limit"] == 100


def test_negative_page(client):

    response = client.get("/api/admin/audit/logs?page=-1")

    assert response.status_code == 200

    assert response.get_json()["page"] == 1


@pytest.mark.parametrize(
    "query",
    [
        "severity=INVALID",
        "event_type=INVALID",
        "outcome=INVALID",
    ],
)
def test_invalid_filter(client, query):

    response = client.get(f"/api/admin/audit/logs?{query}")

    assert response.status_code == 400


def test_long_username_filter(client):

    username = "a" * 100

    response = client.get(f"/api/admin/audit/logs?username={username}")

    assert response.status_code == 400


def test_audit_metadata(client, audit):

    seed_events(audit)

    response = client.get("/api/admin/audit/logs?event_type=SCAN_COMPLETED")

    data = response.get_json()

    assert data["events"][0]["metadata"]["incident_count"] == 5


def test_audit_delete_not_supported(client):

    response = client.delete("/api/admin/audit/logs")

    assert response.status_code == 405


def test_audit_post_not_supported(client):

    response = client.post("/api/admin/audit/logs")

    assert response.status_code == 405


def test_audit_response_not_cached(client):

    response = client.get("/api/admin/audit/logs")

    assert "no-store" in response.headers["Cache-Control"]
