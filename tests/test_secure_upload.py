import io

import pytest

from dashboard.app import create_app

TEST_PASSWORD = "synthetic-test-passphrase-123"

SAMPLE_LOG = (
    b'192.0.2.10 - - [01/Jan/2026:10:00:00 +0000] "GET /.env HTTP/1.1" 403 100\n'
)


@pytest.fixture
def app(tmp_path):

    application = create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "synthetic-test-only-key",
            "DATABASE_PATH": tmp_path / "upload.db",
            "REPORT_DIR": tmp_path / "reports",
            "CACHE_PATH": tmp_path / "feed.txt",
            "RATELIMIT_ENABLED": False,
            "SESSION_COOKIE_SECURE": False,
        }
    )

    application.extensions["threatlog_auth"].create_user(
        "testanalyst",
        TEST_PASSWORD,
        role="analyst",
    )

    return application


@pytest.fixture
def client(app):

    client = app.test_client()

    client.get("/login")

    with client.session_transaction() as session:
        token = session["csrf_token"]

    response = client.post(
        "/login",
        data={
            "username": "testanalyst",
            "password": TEST_PASSWORD,
            "csrf_token": token,
        },
    )

    assert response.status_code == 302

    return client


def upload(client, filename, content):

    with client.session_transaction() as session:
        token = session["csrf_token"]

    return client.post(
        "/api/scan",
        data={
            "file": (
                io.BytesIO(content),
                filename,
            )
        },
        headers={"X-CSRF-Token": token},
        content_type="multipart/form-data",
    )


def test_valid_upload(client):

    response = upload(
        client,
        "access.log",
        SAMPLE_LOG,
    )

    assert response.status_code == 200


@pytest.mark.parametrize(
    ("filename", "content", "code"),
    [
        (
            "../access.log",
            SAMPLE_LOG,
            "UNSAFE_FILENAME",
        ),
        (
            "access.exe",
            SAMPLE_LOG,
            "INVALID_EXTENSION",
        ),
        (
            "access.log",
            b"",
            "EMPTY_FILE",
        ),
        (
            "access.log",
            b"MZsynthetic",
            "BLOCKED_FILE_SIGNATURE",
        ),
        (
            "access.log",
            b"log\x00content",
            "BINARY_CONTENT",
        ),
        (
            "access.log",
            b"invalid\xff",
            "INVALID_ENCODING",
        ),
        (
            "access.log",
            b"a" * 65537,
            "LINE_TOO_LONG",
        ),
    ],
)
def test_invalid_upload(
    client,
    filename,
    content,
    code,
):

    response = upload(
        client,
        filename,
        content,
    )

    assert response.status_code == 400

    assert response.get_json()["code"] == code


def test_oversized_upload(client):

    response = upload(
        client,
        "large.log",
        b"a" * (5 * 1024 * 1024 + 1),
    )

    assert response.status_code == 413


def test_rejected_upload_audited(app, client):

    upload(
        client,
        "binary.log",
        b"content\x00",
    )

    audit = app.extensions["threatlog_audit"]

    events = audit.get_logs(event_type="SCAN_FAILED")["events"]

    assert events

    assert events[0]["metadata"]["reason_code"] == "BINARY_CONTENT"


def test_invalid_upload_not_scanned(app, client):

    upload(client, "invalid.log", b"\x00")

    audit = app.extensions["threatlog_audit"]

    assert audit.get_logs(event_type="SCAN_STARTED")["total"] == 0


def test_busy_scanner(app, client):

    gate = app.extensions["threatlog_scan_gate"]

    with gate.acquire() as acquired:
        assert acquired is True

        response = upload(
            client,
            "access.log",
            SAMPLE_LOG,
        )

        assert response.status_code == 503

        assert response.get_json()["code"] == "SCAN_BUSY"
