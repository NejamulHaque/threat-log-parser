"""
ThreatLog SOC Platform
Dashboard Integration Tests

Author: Nejamul Haque
Version: 2.0.0
"""

import io
import json

import pytest

from dashboard.app import create_app

TEST_USERNAME = "dashboardtester"
TEST_PASSWORD = "synthetic-test-passphrase-123"


# ============================================================
# APPLICATION FIXTURE
# ============================================================


@pytest.fixture
def app(tmp_path):
    """Create an isolated application for testing."""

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

    manager.create_user(
        TEST_USERNAME,
        TEST_PASSWORD,
        role="admin",
    )

    return application


# ============================================================
# AUTHENTICATED CLIENT
# ============================================================


@pytest.fixture
def client(app):
    """Create an authenticated administrator test client."""

    client = app.test_client()

    response = client.get("/login")

    assert response.status_code == 200

    with client.session_transaction() as session:
        token = session["csrf_token"]

    response = client.post(
        "/login",
        data={
            "username": TEST_USERNAME,
            "password": TEST_PASSWORD,
            "csrf_token": token,
        },
    )

    assert response.status_code == 302

    response = client.get("/")

    assert response.status_code == 200

    return client


@pytest.fixture
def anonymous_client(app):
    """Create a client without authentication."""

    return app.test_client()


# ============================================================
# TEST HELPERS
# ============================================================


def csrf_headers(client):
    """Retrieve the authenticated session CSRF token."""

    with client.session_transaction() as session:
        token = session["csrf_token"]

    return {
        "X-CSRF-Token": token,
    }


def sample_log():
    """Return a synthetic suspicious access log."""

    return b'192.0.2.10 - - [01/Jan/2026:10:00:00 +0000] "GET /.env HTTP/1.1" 403 100\n'


def upload_log(client, content=None, filename="sample.log"):
    """Upload a synthetic log for analysis."""

    if content is None:
        content = sample_log()

    return client.post(
        "/api/scan",
        data={
            "file": (
                io.BytesIO(content),
                filename,
            ),
        },
        headers=csrf_headers(client),
        content_type="multipart/form-data",
    )


# ============================================================
# DASHBOARD TESTS
# ============================================================


def test_dashboard(client):
    response = client.get("/")

    assert response.status_code == 200
    assert b"ThreatLog" in response.data


def test_health(anonymous_client):
    response = anonymous_client.get("/api/health")

    assert response.status_code == 200

    data = response.get_json()

    assert data["status"] == "online"
    assert data["version"] == "2.0.0"


def test_statistics(client):
    response = client.get("/api/statistics")

    assert response.status_code == 200

    data = response.get_json()

    assert data["total_scans"] == 0
    assert data["total_logs"] == 0
    assert data["total_incidents"] == 0


def test_incidents(client):
    response = client.get("/api/incidents")

    assert response.status_code == 200
    assert response.get_json() == []


# ============================================================
# CSRF AND FILE VALIDATION
# ============================================================


def test_missing_csrf(client):
    response = client.post(
        "/api/scan",
        data={
            "file": (
                io.BytesIO(sample_log()),
                "sample.log",
            ),
        },
        content_type="multipart/form-data",
    )

    assert response.status_code == 403


def test_invalid_csrf(client):
    response = client.post(
        "/api/scan",
        data={
            "file": (
                io.BytesIO(sample_log()),
                "sample.log",
            ),
        },
        headers={
            "X-CSRF-Token": "invalid-token",
        },
        content_type="multipart/form-data",
    )

    assert response.status_code == 403


def test_missing_file(client):
    response = client.post(
        "/api/scan",
        headers=csrf_headers(client),
    )

    assert response.status_code == 400


def test_invalid_extension(client):
    response = upload_log(
        client,
        filename="sample.exe",
    )

    assert response.status_code == 400


def test_empty_file(client):
    response = upload_log(
        client,
        content=b"",
    )

    assert response.status_code == 400


# ============================================================
# LOG SCANNING
# ============================================================


def test_valid_scan(client):
    response = upload_log(client)

    assert response.status_code == 200

    data = response.get_json()

    assert data["statistics"]["total_logs"] == 1
    assert data["statistics"]["total_incidents"] == 1

    assert len(data["incidents"]) == 1

    incident = data["incidents"][0]

    assert incident["ip"] == "192.0.2.10"

    assert len(data["downloads"]) == 3


def test_clean_scan(client):
    content = (
        b'192.0.2.20 - - [01/Jan/2026:10:00:00 +0000] "GET /home HTTP/1.1" 200 100\n'
    )

    response = upload_log(
        client,
        content=content,
    )

    assert response.status_code == 200

    data = response.get_json()

    assert data["statistics"]["total_logs"] == 1
    assert data["statistics"]["total_incidents"] == 0


def test_statistics_after_scan(client):
    response = upload_log(client)

    assert response.status_code == 200

    response = client.get("/api/statistics")

    data = response.get_json()

    assert data["total_scans"] == 1
    assert data["total_logs"] == 1
    assert data["total_incidents"] == 1


# ============================================================
# REPORT DOWNLOADS
# ============================================================


def test_report_download(client):
    response = upload_log(client)

    assert response.status_code == 200

    data = response.get_json()

    report = next(item for item in data["downloads"] if item["format"] == "json")

    response = client.get(report["url"])

    assert response.status_code == 200

    assert "attachment" in response.headers.get(
        "Content-Disposition",
        "",
    )

    report_data = json.loads(response.data)

    assert report_data["statistics"]["total_incidents"] == 1


def test_invalid_report_filename(client):
    response = client.get("/api/reports/invalid.json")

    assert response.status_code == 404


# ============================================================
# AUTHENTICATION ENFORCEMENT
# ============================================================


def test_anonymous_dashboard_redirect(anonymous_client):
    response = anonymous_client.get("/")

    assert response.status_code == 302
    assert "/login" in response.headers["Location"]


@pytest.mark.parametrize(
    "endpoint",
    [
        "/api/statistics",
        "/api/incidents",
    ],
)
def test_anonymous_api_access(anonymous_client, endpoint):
    response = anonymous_client.get(endpoint)

    assert response.status_code == 401


def test_anonymous_scan(anonymous_client):
    response = anonymous_client.post("/api/scan")

    assert response.status_code == 401


# ============================================================
# SECURITY HEADERS
# ============================================================


def test_security_headers(client):
    response = client.get("/")

    assert response.headers["X-Content-Type-Options"] == ("nosniff")

    assert response.headers["X-Frame-Options"] == "DENY"

    assert response.headers["Referrer-Policy"] == ("no-referrer")

    assert "Content-Security-Policy" in response.headers

    assert "no-store" in response.headers["Cache-Control"]
