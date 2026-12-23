"""Automated tests for ThreatLog rate limiting."""

import io

import pytest

from dashboard.app import create_app
from dashboard.rate_limit import limiter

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
            "RATELIMIT_ENABLED": True,
            "RATELIMIT_STORAGE_URI": "memory://",
            "RATELIMIT_HEADERS_ENABLED": True,
            "SESSION_COOKIE_SECURE": False,
        }
    )

    manager = application.extensions["threatlog_auth"]

    manager.create_user(
        "testanalyst",
        TEST_PASSWORD,
        role="analyst",
    )

    manager.create_user(
        "secondanalyst",
        TEST_PASSWORD,
        role="analyst",
    )

    manager.create_user(
        "testviewer",
        TEST_PASSWORD,
        role="viewer",
    )

    with application.app_context():
        limiter.reset()

    yield application

    with application.app_context():
        limiter.reset()


@pytest.fixture
def client(app):

    return app.test_client()


@pytest.fixture
def audit(app):

    return app.extensions["threatlog_audit"]


# ============================================================
# TEST HELPERS
# ============================================================


def get_csrf_token(client):

    with client.session_transaction() as session:
        return session["csrf_token"]


def login(
    client,
    username="testanalyst",
    password=TEST_PASSWORD,
):

    client.get("/login")

    return client.post(
        "/login",
        data={
            "username": username,
            "password": password,
            "csrf_token": get_csrf_token(client),
        },
    )


def upload_log(client):

    content = (
        b'192.0.2.10 - - [01/Jan/2026:10:00:00 +0000] "GET /.env HTTP/1.1" 403 100\n'
    )

    return client.post(
        "/api/scan",
        data={
            "file": (
                io.BytesIO(content),
                "sample.log",
            ),
        },
        headers={
            "X-CSRF-Token": get_csrf_token(client),
        },
        content_type="multipart/form-data",
    )


# ============================================================
# LOGIN RATE LIMITING
# ============================================================


def test_login_rate_limit(client):

    for _ in range(5):
        response = login(
            client,
            password="incorrect-test-password",
        )

        assert response.status_code == 401

    response = login(
        client,
        password="incorrect-test-password",
    )

    assert response.status_code == 429


def test_login_get_not_limited(client):

    for _ in range(10):
        response = client.get("/login")

        assert response.status_code == 200


def test_login_rate_limit_audit(client, audit):

    for _ in range(6):
        response = login(
            client,
            password="incorrect-test-password",
        )

    assert response.status_code == 429

    result = audit.get_logs(event_type="RATE_LIMIT_EXCEEDED")

    assert result["total"] == 1

    event = result["events"][0]

    assert event["outcome"] == "DENIED"
    assert event["metadata"]["status_code"] == 429


def test_login_limit_shared_across_clients(app):

    first = app.test_client()
    second = app.test_client()

    for _ in range(5):
        response = login(
            first,
            password="incorrect-test-password",
        )

        assert response.status_code == 401

    response = login(
        second,
        password="incorrect-test-password",
    )

    assert response.status_code == 429


# ============================================================
# SCAN RATE LIMITING
# ============================================================


def test_scan_rate_limit(client):

    assert login(client).status_code == 302

    for _ in range(5):
        response = upload_log(client)

        assert response.status_code == 200

    response = upload_log(client)

    assert response.status_code == 429


def test_scan_rate_limit_json_response(client):

    assert login(client).status_code == 302

    for _ in range(6):
        response = upload_log(client)

    assert response.status_code == 429

    data = response.get_json()

    assert data["code"] == "RATE_LIMIT_EXCEEDED"


def test_scan_limit_is_per_user(app):

    first = app.test_client()
    second = app.test_client()

    assert login(first).status_code == 302

    assert (
        login(
            second,
            username="secondanalyst",
        ).status_code
        == 302
    )

    for _ in range(5):
        assert upload_log(first).status_code == 200

    assert upload_log(first).status_code == 429

    assert upload_log(second).status_code == 200


def test_blocked_scan_does_not_start(client, audit):

    assert login(client).status_code == 302

    for _ in range(6):
        response = upload_log(client)

    assert response.status_code == 429

    started = audit.get_logs(event_type="SCAN_STARTED")

    assert started["total"] == 5


def test_scan_rate_limit_audit_identity(client, audit):

    assert login(client).status_code == 302

    for _ in range(6):
        response = upload_log(client)

    assert response.status_code == 429

    events = audit.get_logs(event_type="RATE_LIMIT_EXCEEDED")["events"]

    assert len(events) == 1

    assert events[0]["username"] == "testanalyst"


# ============================================================
# REPORT RATE LIMITING
# ============================================================


def test_report_download_rate_limit(client):

    assert login(client).status_code == 302

    response = upload_log(client)

    assert response.status_code == 200

    report_url = response.get_json()["downloads"][0]["url"]

    for _ in range(20):
        response = client.get(report_url)

        assert response.status_code == 200

        response.close()

    response = client.get(report_url)

    assert response.status_code == 429


# ============================================================
# RATE LIMIT HEADERS
# ============================================================


def test_rate_limit_headers(client):

    assert login(client).status_code == 302

    response = client.get("/api/statistics")

    assert response.status_code == 200

    assert "X-RateLimit-Limit" in response.headers

    assert "X-RateLimit-Remaining" in response.headers


def test_retry_after_header(client):

    for _ in range(6):
        response = login(
            client,
            password="incorrect-test-password",
        )

    assert response.status_code == 429

    assert "Retry-After" in response.headers


# ============================================================
# HEALTH AND AUTHORIZATION
# ============================================================


def test_health_endpoint_is_exempt(client):

    for _ in range(100):
        response = client.get("/api/health")

        assert response.status_code == 200


def test_anonymous_scan_remains_protected(client):

    response = client.post("/api/scan")

    assert response.status_code == 401


def test_viewer_scan_remains_forbidden(client):

    assert (
        login(
            client,
            username="testviewer",
        ).status_code
        == 302
    )

    response = upload_log(client)

    assert response.status_code == 403
