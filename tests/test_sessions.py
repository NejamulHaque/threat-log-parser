import sqlite3
from contextlib import closing

import pytest

from dashboard.app import create_app

TEST_PASSWORD = "synthetic-test-passphrase-123"


@pytest.fixture
def app(tmp_path):

    application = create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "synthetic-test-only-key",
            "DATABASE_PATH": tmp_path / "sessions.db",
            "REPORT_DIR": tmp_path / "reports",
            "CACHE_PATH": tmp_path / "feed.txt",
            "RATELIMIT_ENABLED": False,
            "SESSION_COOKIE_SECURE": False,
        }
    )

    application.extensions["threatlog_auth"].create_user(
        "testadmin",
        TEST_PASSWORD,
        role="admin",
    )

    return application


def csrf_token(client):

    with client.session_transaction() as session:
        return session["csrf_token"]


def login(client):

    client.get("/login")

    response = client.post(
        "/login",
        data={
            "username": "testadmin",
            "password": TEST_PASSWORD,
            "csrf_token": csrf_token(client),
        },
    )

    assert response.status_code == 302


def session_cookie(app, client):

    return client.get_cookie(app.config["SESSION_COOKIE_NAME"]).value


def test_session_rotation(app):

    client = app.test_client()

    client.get("/login")

    before = session_cookie(app, client)

    login(client)

    after = session_cookie(app, client)

    assert before != after


def test_session_cookie_is_opaque(app):

    client = app.test_client()

    login(client)

    sid = session_cookie(app, client)

    assert len(sid) == 43

    assert "testadmin" not in sid


def test_authenticated_session(app):

    client = app.test_client()

    login(client)

    assert client.get("/").status_code == 200


def test_session_revoked_after_logout(app):

    client = app.test_client()

    login(client)

    old_sid = session_cookie(app, client)

    response = client.post(
        "/logout",
        data={"csrf_token": csrf_token(client)},
    )

    assert response.status_code == 302

    replay = app.test_client()

    replay.set_cookie(
        app.config["SESSION_COOKIE_NAME"],
        old_sid,
    )

    assert replay.get("/api/statistics").status_code == 401


def test_idle_session_expiration(app):

    client = app.test_client()

    login(client)

    with (
        closing(sqlite3.connect(app.config["DATABASE_PATH"])) as connection,
        connection,
    ):
        connection.execute("UPDATE web_sessions SET last_seen = 0")

    assert client.get("/api/statistics").status_code == 401


def test_absolute_session_expiration(app):

    client = app.test_client()

    login(client)

    with (
        closing(sqlite3.connect(app.config["DATABASE_PATH"])) as connection,
        connection,
    ):
        connection.execute("UPDATE web_sessions SET created_at = 0")

    assert client.get("/api/statistics").status_code == 401


def test_unknown_session_rejected(app):

    client = app.test_client()

    client.set_cookie(
        app.config["SESSION_COOKIE_NAME"],
        "a" * 43,
    )

    assert client.get("/api/statistics").status_code == 401


def test_session_identifier_not_stored_plaintext(app):

    client = app.test_client()

    login(client)

    sid = session_cookie(app, client)

    with closing(sqlite3.connect(app.config["DATABASE_PATH"])) as connection:
        rows = connection.execute("SELECT sid_hash FROM web_sessions").fetchall()

    assert rows

    assert sid not in str(rows)
