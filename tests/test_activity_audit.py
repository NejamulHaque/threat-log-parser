"""Tests for scan and report activity auditing."""

import io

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
        "testanalyst",
        TEST_PASSWORD,
        role="analyst",
    )

    manager.create_user(
        "testviewer",
        TEST_PASSWORD,
        role="viewer",
    )

    return application


@pytest.fixture
def audit(app):

    return app.extensions["threatlog_audit"]


def authenticated_client(app, username="testanalyst"):

    client = app.test_client()

    client.get("/login")

    with client.session_transaction() as session:
        token = session["csrf_token"]

    response = client.post(
        "/login",
        data={
            "username": username,
            "password": TEST_PASSWORD,
            "csrf_token": token,
        },
    )

    assert response.status_code == 302

    return client


@pytest.fixture
def client(app):

    return authenticated_client(app)


def csrf_headers(client):

    with client.session_transaction() as session:
        token = session["csrf_token"]

    return {"X-CSRF-Token": token}


def upload_log(
    client,
    filename="sample.log",
    content=None,
):

    if content is None:
        content = (
            b"192.0.2.10 - - "
            b"[01/Jan/2026:10:00:00 +0000] "
            b'"GET /.env HTTP/1.1" 403 100\n'
        )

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


def get_events(audit, event_type):

    return audit.get_logs(event_type=event_type)["events"]


# ============================================================
# SUCCESSFUL SCAN AUDITING
# ============================================================


def test_scan_started_event(client, audit):

    response = upload_log(client)

    assert response.status_code == 200

    events = get_events(audit, "SCAN_STARTED")

    assert len(events) == 1
    assert events[0]["username"] == "testanalyst"


def test_scan_completed_event(client, audit):

    response = upload_log(client)

    assert response.status_code == 200

    events = get_events(audit, "SCAN_COMPLETED")

    assert len(events) == 1
    assert events[0]["outcome"] == "SUCCESS"


def test_scan_metadata(client, audit):

    response = upload_log(client)

    assert response.status_code == 200

    event = get_events(
        audit,
        "SCAN_COMPLETED",
    )[0]

    assert event["metadata"]["total_logs"] == 1

    assert event["metadata"]["incident_count"] == 1

    assert event["metadata"]["scan_id"] == (response.get_json()["metadata"]["scan_id"])


def test_scan_request_correlation(client, audit):

    response = upload_log(client)

    assert response.status_code == 200

    started = get_events(
        audit,
        "SCAN_STARTED",
    )[0]

    completed = get_events(
        audit,
        "SCAN_COMPLETED",
    )[0]

    assert started["metadata"]["request_id"] == (completed["metadata"]["request_id"])


# ============================================================
# REJECTED SCAN AUDITING
# ============================================================


def test_invalid_extension_audit(client, audit):

    response = upload_log(
        client,
        filename="sample.exe",
    )

    assert response.status_code == 400

    event = get_events(
        audit,
        "SCAN_FAILED",
    )[0]

    assert event["metadata"]["reason_code"] == ("INVALID_EXTENSION")


def test_missing_file_audit(client, audit):

    response = client.post(
        "/api/scan",
        headers=csrf_headers(client),
    )

    assert response.status_code == 400

    event = get_events(
        audit,
        "SCAN_FAILED",
    )[0]

    assert event["metadata"]["reason_code"] == ("MISSING_FILE")


def test_empty_file_audit(client, audit):

    response = upload_log(
        client,
        content=b"",
    )

    assert response.status_code == 400

    event = get_events(
        audit,
        "SCAN_FAILED",
    )[0]

    assert event["metadata"]["reason_code"] == ("EMPTY_FILE")


def test_invalid_csrf_audit(client, audit):

    response = client.post("/api/scan")

    assert response.status_code == 403

    events = get_events(
        audit,
        "CSRF_FAILED",
    )

    assert len(events) == 1

    assert events[0]["outcome"] == "DENIED"


def test_viewer_scan_denied(app, audit):

    client = authenticated_client(
        app,
        username="testviewer",
    )

    response = upload_log(client)

    assert response.status_code == 403

    events = get_events(
        audit,
        "ACCESS_DENIED",
    )

    assert len(events) == 1

    assert events[0]["username"] == "testviewer"

    assert (
        get_events(
            audit,
            "SCAN_STARTED",
        )
        == []
    )


# ============================================================
# PROCESSING FAILURE AUDITING
# ============================================================


def test_scan_processing_failure(
    client,
    audit,
    monkeypatch,
):

    def failing_scan(*args, **kwargs):

        raise RuntimeError("Synthetic processing failure")

    monkeypatch.setattr(
        "dashboard.app.ThreatScanner.scan",
        failing_scan,
    )

    response = upload_log(client)

    assert response.status_code == 500

    started = get_events(
        audit,
        "SCAN_STARTED",
    )[0]

    failed = get_events(
        audit,
        "SCAN_FAILED",
    )[0]

    assert failed["outcome"] == "FAILURE"

    assert failed["metadata"]["reason_code"] == ("PROCESSING_ERROR")

    assert started["metadata"]["request_id"] == (failed["metadata"]["request_id"])

    assert (
        get_events(
            audit,
            "SCAN_COMPLETED",
        )
        == []
    )


# ============================================================
# REPORT DOWNLOAD AUDITING
# ============================================================


@pytest.mark.parametrize(
    "report_format",
    ["json", "csv", "html"],
)
def test_report_download_audit(
    client,
    audit,
    report_format,
):

    response = upload_log(client)

    assert response.status_code == 200

    result = response.get_json()

    report = next(
        item for item in result["downloads"] if item["format"] == report_format
    )

    download = client.get(report["url"])

    assert download.status_code == 200

    events = get_events(
        audit,
        "REPORT_DOWNLOADED",
    )

    assert len(events) == 1

    event = events[0]

    assert event["username"] == "testanalyst"

    assert event["metadata"]["report_format"] == (report_format)

    assert event["metadata"]["scan_id"] == (result["metadata"]["scan_id"])


def test_invalid_report_not_audited_as_download(
    client,
    audit,
):

    response = client.get("/api/reports/invalid.json")

    assert response.status_code == 404

    assert (
        get_events(
            audit,
            "REPORT_DOWNLOADED",
        )
        == []
    )


def test_viewer_report_download_denied(
    app,
    client,
    audit,
):

    response = upload_log(client)

    assert response.status_code == 200

    report = response.get_json()["downloads"][0]

    viewer = authenticated_client(
        app,
        username="testviewer",
    )

    response = viewer.get(report["url"])

    assert response.status_code == 403

    assert (
        get_events(
            audit,
            "REPORT_DOWNLOADED",
        )
        == []
    )

    assert len(get_events(audit, "ACCESS_DENIED")) == 1


# ============================================================
# SENSITIVE DATA PROTECTION
# ============================================================


def test_raw_log_not_in_audit(client, audit):

    content = (
        b"192.0.2.10 - - "
        b"[01/Jan/2026:10:00:00 +0000] "
        b'"GET /.env?marker=synthetic-private-value '
        b'HTTP/1.1" 403 100\n'
    )

    response = upload_log(
        client,
        content=content,
    )

    assert response.status_code == 200

    assert "synthetic-private-value" not in str(audit.get_logs())


def test_csrf_token_not_in_activity_audit(
    client,
    audit,
):

    token = csrf_headers(client)["X-CSRF-Token"]

    response = upload_log(client)

    assert response.status_code == 200

    assert token not in str(audit.get_logs())


def test_report_head_not_recorded_as_download(
    client,
    audit,
):

    response = upload_log(client)

    assert response.status_code == 200

    report = response.get_json()["downloads"][0]

    response = client.head(report["url"])

    assert response.status_code == 200

    assert (
        get_events(
            audit,
            "REPORT_DOWNLOADED",
        )
        == []
    )
