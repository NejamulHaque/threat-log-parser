"""
ThreatLog SOC Platform
Final Security Integration Tests

Author: Nejamul Haque
Version: 2.0.0
Stage: 7.4.6
"""

import io

import pytest

from dashboard.app import create_app

TEST_PASSWORD = "synthetic-test-passphrase-123"

PORTFOLIO_URL = b"https://nejamulhaque.vercel.app"


@pytest.fixture
def app(tmp_path):

    application = create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "synthetic-test-only-key",
            "DATABASE_PATH": tmp_path / "security.db",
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


def csrf_token(client):

    with client.session_transaction() as session:
        return session["csrf_token"]


def authenticated_client(app, role="admin"):

    client = app.test_client()

    client.get("/login")

    response = client.post(
        "/login",
        data={
            "username": f"test{role}",
            "password": TEST_PASSWORD,
            "csrf_token": csrf_token(client),
        },
    )

    assert response.status_code == 302

    return client


def upload_log(client, token=None):

    sample = (
        b'192.0.2.10 - - [01/Jan/2026:10:00:00 +0000] "GET /.env HTTP/1.1" 403 100\n'
    )

    return client.post(
        "/api/scan",
        data={
            "file": (
                io.BytesIO(sample),
                "sample.log",
            ),
        },
        headers={
            "X-CSRF-Token": (csrf_token(client) if token is None else token),
        },
        content_type="multipart/form-data",
    )


# ============================================================
# ROUTE REGISTRATION
# ============================================================


def test_admin_blueprint_registered(app):

    endpoints = {rule.endpoint for rule in app.url_map.iter_rules()}

    assert "admin.audit_dashboard" in endpoints

    assert "admin.audit_statistics" in endpoints

    assert "admin.audit_logs" in endpoints


# ============================================================
# PORTFOLIO INTEGRATION
# ============================================================


def test_portfolio_on_login_page(app):

    response = app.test_client().get("/login")

    assert response.status_code == 200

    assert PORTFOLIO_URL in response.data


@pytest.mark.parametrize(
    "role",
    ["admin", "analyst", "viewer"],
)
def test_portfolio_on_dashboard(app, role):

    client = authenticated_client(app, role)

    response = client.get("/")

    assert response.status_code == 200

    assert PORTFOLIO_URL in response.data


def test_portfolio_on_audit_dashboard(app):

    client = authenticated_client(app)

    response = client.get("/admin/audit")

    assert response.status_code == 200

    assert PORTFOLIO_URL in response.data


# ============================================================
# DEFAULT-DENY ACCESS CONTROL
# ============================================================


@pytest.mark.parametrize(
    "endpoint",
    [
        "/api/statistics",
        "/api/incidents",
        "/api/admin/audit/logs",
        "/api/admin/audit/statistics",
    ],
)
def test_anonymous_api_access_denied(app, endpoint):

    client = app.test_client()

    response = client.get(endpoint)

    assert response.status_code == 401


@pytest.mark.parametrize(
    "role",
    ["analyst", "viewer"],
)
def test_admin_access_denied_and_audited(
    app,
    audit,
    role,
):

    client = authenticated_client(app, role)

    response = client.get("/api/admin/audit/logs")

    assert response.status_code == 403

    events = audit.get_logs(
        event_type="ACCESS_DENIED",
        username=f"test{role}",
    )["events"]

    assert events

    assert events[0]["outcome"] == "DENIED"


# ============================================================
# SESSION SECURITY
# ============================================================


def test_session_cookie_security(app):

    client = app.test_client()

    response = client.get("/login")

    cookie = response.headers.get(
        "Set-Cookie",
        "",
    )

    assert "HttpOnly" in cookie

    assert "SameSite=Strict" in cookie


def test_csrf_rotated_after_login(app):

    client = app.test_client()

    client.get("/login")

    previous_token = csrf_token(client)

    response = client.post(
        "/login",
        data={
            "username": "testadmin",
            "password": TEST_PASSWORD,
            "csrf_token": previous_token,
        },
    )

    assert response.status_code == 302

    assert csrf_token(client) != previous_token


def test_logout_revokes_current_session(app):

    client = authenticated_client(app)

    response = client.post(
        "/logout",
        data={
            "csrf_token": csrf_token(client),
        },
    )

    assert response.status_code == 302

    response = client.get("/api/admin/audit/logs")

    assert response.status_code == 401


# ============================================================
# SECURITY EVENT CORRELATION
# ============================================================


def test_complete_scan_audit_lifecycle(app, audit):

    client = authenticated_client(
        app,
        role="analyst",
    )

    response = upload_log(client)

    assert response.status_code == 200

    result = response.get_json()

    scan_id = result["metadata"]["scan_id"]

    started = audit.get_logs(event_type="SCAN_STARTED")["events"][0]

    completed = audit.get_logs(event_type="SCAN_COMPLETED")["events"][0]

    assert started["metadata"]["request_id"] == completed["metadata"]["request_id"]

    assert completed["metadata"]["scan_id"] == scan_id

    assert completed["outcome"] == "SUCCESS"

    report = result["downloads"][0]

    download = client.get(report["url"])

    assert download.status_code == 200

    download.close()

    downloaded = audit.get_logs(event_type="REPORT_DOWNLOADED")["events"][0]

    assert downloaded["metadata"]["scan_id"] == scan_id


def test_invalid_csrf_does_not_start_scan(app, audit):

    client = authenticated_client(
        app,
        role="analyst",
    )

    response = upload_log(
        client,
        token="invalid-token",
    )

    assert response.status_code == 403

    assert audit.get_logs(event_type="CSRF_FAILED")["total"] == 1

    assert audit.get_logs(event_type="SCAN_STARTED")["total"] == 0


def test_viewer_cannot_start_scan(app, audit):

    client = authenticated_client(
        app,
        role="viewer",
    )

    response = upload_log(client)

    assert response.status_code == 403

    assert audit.get_logs(event_type="SCAN_STARTED")["total"] == 0


# ============================================================
# AUDIT DATA CONFIDENTIALITY
# ============================================================


def test_password_not_exposed_in_audit(app, audit):

    authenticated_client(app)

    events = audit.get_logs()["events"]

    assert TEST_PASSWORD not in str(events)


def test_csrf_token_not_exposed_in_audit(app, audit):

    client = authenticated_client(app)

    token = csrf_token(client)

    upload_log(client)

    events = audit.get_logs()["events"]

    assert token not in str(events)


# ============================================================
# SECURITY RESPONSE HEADERS
# ============================================================


@pytest.mark.parametrize(
    "endpoint",
    [
        "/",
        "/admin/audit",
        "/api/admin/audit/logs",
        "/api/admin/audit/statistics",
    ],
)
def test_security_headers(app, endpoint):

    client = authenticated_client(app)

    response = client.get(endpoint)

    assert response.status_code == 200

    assert response.headers["X-Content-Type-Options"] == "nosniff"

    assert response.headers["X-Frame-Options"] == "DENY"

    assert "no-store" in response.headers["Cache-Control"]

    assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]


def test_audit_logs_cannot_be_deleted(app):

    client = authenticated_client(app)

    response = client.delete("/api/admin/audit/logs")

    assert response.status_code == 405


def test_public_health_endpoint(app):

    client = app.test_client()

    response = client.get("/api/health")

    assert response.status_code == 200

    assert response.get_json()["status"] == "online"
