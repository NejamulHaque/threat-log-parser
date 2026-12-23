"""Integration tests for application security auditing."""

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

    manager.create_user(
        "testadmin",
        TEST_PASSWORD,
        role="admin",
    )

    manager.create_user(
        "testviewer",
        TEST_PASSWORD,
        role="viewer",
    )

    return application


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def audit(app):
    return app.extensions["threatlog_audit"]


def csrf_token(client):

    client.get("/login")

    with client.session_transaction() as session:
        return session["csrf_token"]


def sign_in(client, username="testadmin"):

    return client.post(
        "/login",
        data={
            "username": username,
            "password": TEST_PASSWORD,
            "csrf_token": csrf_token(client),
        },
    )


def test_successful_login_is_audited(client, audit):

    response = sign_in(client)

    assert response.status_code == 302

    events = audit.get_logs(event_type="LOGIN_SUCCESS")["events"]

    assert len(events) == 1
    assert events[0]["username"] == "testadmin"
    assert events[0]["outcome"] == "SUCCESS"


def test_failed_login_is_audited(client, audit):

    response = client.post(
        "/login",
        data={
            "username": "testadmin",
            "password": "incorrect-test-password",
            "csrf_token": csrf_token(client),
        },
    )

    assert response.status_code == 401

    events = audit.get_logs(event_type="LOGIN_FAILED")["events"]

    assert len(events) == 1
    assert events[0]["outcome"] == "FAILURE"


def test_login_csrf_failure_is_audited(client, audit):

    response = client.post(
        "/login",
        data={
            "username": "testadmin",
            "password": TEST_PASSWORD,
        },
    )

    assert response.status_code == 400

    result = audit.get_logs(event_type="CSRF_FAILED")

    assert result["total"] == 1


def test_logout_is_audited(client, audit):

    sign_in(client)

    with client.session_transaction() as session:
        token = session["csrf_token"]

    response = client.post(
        "/logout",
        data={"csrf_token": token},
    )

    assert response.status_code == 302

    events = audit.get_logs(event_type="LOGOUT")["events"]

    assert len(events) == 1
    assert events[0]["username"] == "testadmin"


def test_logout_csrf_failure_is_audited(client, audit):

    sign_in(client)

    response = client.post("/logout")

    assert response.status_code == 400

    result = audit.get_logs(event_type="CSRF_FAILED")

    assert result["total"] == 1


def test_anonymous_access_is_audited(client, audit):

    response = client.get("/api/statistics")

    assert response.status_code == 401

    events = audit.get_logs(event_type="ACCESS_DENIED")["events"]

    assert len(events) == 1
    assert events[0]["username"] == "anonymous"


def test_viewer_permission_violation(client, audit):

    sign_in(
        client,
        username="testviewer",
    )

    response = client.post("/api/scan")

    assert response.status_code == 403

    events = audit.get_logs(event_type="ACCESS_DENIED")["events"]

    assert len(events) == 1
    assert events[0]["username"] == "testviewer"

    assert events[0]["metadata"]["reason_code"] == "INSUFFICIENT_PERMISSIONS"


def test_password_not_in_audit_logs(client, audit):

    sign_in(client)

    result = audit.get_logs()

    assert TEST_PASSWORD not in str(result)


def test_csrf_token_not_in_audit_logs(client, audit):

    token = csrf_token(client)

    client.post(
        "/login",
        data={
            "username": "testadmin",
            "password": TEST_PASSWORD,
            "csrf_token": token,
        },
    )

    assert token not in str(audit.get_logs())


def test_health_endpoint_remains_public(client, audit):

    response = client.get("/api/health")

    assert response.status_code == 200
    assert audit.get_logs()["total"] == 0
