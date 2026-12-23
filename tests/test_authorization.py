"""Tests for role-based access control."""

import io

import pytest

from dashboard.app import create_app
from src.security.authorization import (
    get_permissions,
    has_permission,
    require_permission,
)


@pytest.fixture
def password():
    return "synthetic-test-passphrase-123"


@pytest.fixture
def app(tmp_path, password):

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
        manager.create_user(role, password, role)

    return application


def authenticated_client(app, role, password):

    client = app.test_client()

    client.get("/login")

    with client.session_transaction() as session:
        token = session["csrf_token"]

    response = client.post(
        "/login",
        data={
            "username": role,
            "password": password,
            "csrf_token": token,
        },
    )

    assert response.status_code == 302

    return client


def test_admin_permissions():
    assert has_permission("admin", "users:manage")
    assert has_permission("admin", "logs:scan")
    assert has_permission("admin", "audit:view")


def test_analyst_permissions():
    assert has_permission("analyst", "logs:scan")
    assert has_permission("analyst", "reports:download")
    assert not has_permission("analyst", "users:manage")


def test_viewer_permissions():
    assert has_permission("viewer", "dashboard:view")
    assert has_permission("viewer", "incidents:view")
    assert not has_permission("viewer", "logs:scan")


def test_unknown_role():
    assert get_permissions("unknown") == frozenset()


def test_unknown_permission():
    assert not has_permission("admin", "unknown:action")


def test_empty_permission_decorator():
    with pytest.raises(ValueError):
        require_permission()


@pytest.mark.parametrize(
    "role",
    ["admin", "analyst", "viewer"],
)
def test_dashboard_access(app, role, password):

    client = authenticated_client(app, role, password)

    assert client.get("/").status_code == 200


@pytest.mark.parametrize(
    "role",
    ["admin", "analyst", "viewer"],
)
def test_statistics_access(app, role, password):

    client = authenticated_client(app, role, password)

    response = client.get("/api/statistics")

    assert response.status_code == 200


@pytest.mark.parametrize(
    "role",
    ["admin", "analyst", "viewer"],
)
def test_incidents_access(app, role, password):

    client = authenticated_client(app, role, password)

    response = client.get("/api/incidents")

    assert response.status_code == 200


def test_viewer_cannot_scan(app, password):

    client = authenticated_client(app, "viewer", password)

    with client.session_transaction() as session:
        token = session["csrf_token"]

    response = client.post(
        "/api/scan",
        headers={"X-CSRF-Token": token},
    )

    assert response.status_code == 403


@pytest.mark.parametrize(
    "role",
    ["admin", "analyst"],
)
def test_authorized_scan(app, role, password):

    client = authenticated_client(app, role, password)

    with client.session_transaction() as session:
        token = session["csrf_token"]

    log = (
        "192.0.2.10 - - "
        "[10/Oct/2026:10:00:00 +0000] "
        '"GET /.env HTTP/1.1" 403 100 '
        '"-" "Mozilla/5.0"\n'
    )

    response = client.post(
        "/api/scan",
        data={
            "file": (
                io.BytesIO(log.encode()),
                "demo.log",
            )
        },
        headers={"X-CSRF-Token": token},
        content_type="multipart/form-data",
    )

    assert response.status_code == 200

    report = response.get_json()

    assert report["statistics"]["total_incidents"] == 1

    download = report["downloads"][0]["url"]

    assert client.get(download).status_code == 200


def test_viewer_cannot_download_reports(app, password):

    client = authenticated_client(app, "viewer", password)

    response = client.get(
        "/api/reports/threat_report_12345678-1234-1234-1234-123456789abc.json"
    )

    assert response.status_code == 403


def test_anonymous_scan_rejected(app):

    client = app.test_client()

    response = client.post("/api/scan")

    assert response.status_code == 401


def test_viewer_cannot_escalate_role(app, password):

    client = authenticated_client(app, "viewer", password)

    with client.session_transaction() as session:
        session["role"] = "admin"

    response = client.post(
        "/api/scan",
        headers={"X-Role": "admin"},
    )

    assert response.status_code == 403


def test_disabled_user_loses_access(app, password):

    from contextlib import closing

    client = authenticated_client(app, "analyst", password)

    manager = app.extensions["threatlog_auth"]

    with closing(manager.connect()) as connection, connection:
        connection.execute(
            "UPDATE users SET active = 0 WHERE username = ?",
            ("analyst",),
        )

    response = client.get("/api/statistics")

    assert response.status_code == 401


def test_viewer_upload_form_hidden(app, password):

    client = authenticated_client(app, "viewer", password)

    response = client.get("/")

    assert b'id="upload-form"' not in response.data


def test_analyst_upload_form_visible(app, password):

    client = authenticated_client(app, "analyst", password)

    response = client.get("/")

    assert b'id="upload-form"' in response.data
