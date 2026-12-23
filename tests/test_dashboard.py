import io

import pytest

from dashboard.app import create_app


@pytest.fixture
def client(tmp_path):
    app = create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "test-only-secret",
            "DATABASE_PATH": tmp_path / "test.db",
            "REPORT_DIR": tmp_path / "reports",
            "CACHE_PATH": tmp_path / "feed.txt",
        }
    )

    return app.test_client()


def csrf_headers(client):
    client.get("/")

    with client.session_transaction() as session:
        return {"X-CSRF-Token": session["csrf_token"]}


def test_dashboard(client):
    response = client.get("/")

    assert response.status_code == 200
    assert b"THREATLOG" in response.data


def test_health(client):
    response = client.get("/api/health")

    assert response.status_code == 200
    assert response.json["status"] == "online"


def test_statistics(client):
    response = client.get("/api/statistics")

    assert response.status_code == 200
    assert response.json["total_incidents"] == 0


def test_incidents(client):
    response = client.get("/api/incidents")

    assert response.status_code == 200
    assert response.json == []


def test_missing_csrf(client):
    response = client.post("/api/scan")

    assert response.status_code == 403


def test_missing_file(client):
    response = client.post(
        "/api/scan",
        headers=csrf_headers(client),
    )

    assert response.status_code == 400


def test_invalid_extension(client):
    response = client.post(
        "/api/scan",
        headers=csrf_headers(client),
        data={
            "file": (
                io.BytesIO(b"test"),
                "invalid.exe",
            )
        },
    )

    assert response.status_code == 400


def test_valid_scan(client):
    content = b'{"ip":"192.0.2.10","path":"/.env","status":404}\n'

    response = client.post(
        "/api/scan",
        headers=csrf_headers(client),
        data={
            "file": (
                io.BytesIO(content),
                "access.log",
            )
        },
    )

    assert response.status_code == 200

    assert response.json["statistics"]["total_incidents"] == 1

    assert len(response.json["downloads"]) == 3


def test_report_download(client):
    response = client.post(
        "/api/scan",
        headers=csrf_headers(client),
        data={
            "file": (
                io.BytesIO(b'{"ip":"192.0.2.10","path":"/home","status":200}\n'),
                "access.log",
            )
        },
    )

    assert response.status_code == 200

    url = response.json["downloads"][0]["url"]

    download = client.get(url)

    assert download.status_code == 200


def test_security_headers(client):
    response = client.get("/")

    assert response.headers["X-Frame-Options"] == "DENY"

    assert "Content-Security-Policy" in response.headers
