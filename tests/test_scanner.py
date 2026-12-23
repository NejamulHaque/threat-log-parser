import json

import pytest

from src.scanner import ThreatScanner


@pytest.fixture
def scanner(tmp_path):
    return ThreatScanner(
        offline=True,
        save_database=False,
        cache_path=tmp_path / "feed.txt",
    )


def create_log(tmp_path, entries):
    file = tmp_path / "access.log"

    content = "\n".join(
        json.dumps(entry) if isinstance(entry, dict) else entry for entry in entries
    )

    file.write_text(content + "\n", encoding="utf-8")

    return file


def test_missing_file(scanner, tmp_path):
    with pytest.raises(FileNotFoundError):
        scanner.scan(tmp_path / "missing.log")


def test_clean_log(scanner, tmp_path):
    file = create_log(
        tmp_path,
        [
            {
                "ip": "192.0.2.10",
                "path": "/home",
                "status": 200,
            },
        ],
    )

    report = scanner.scan(file)

    assert report["statistics"]["total_logs"] == 1
    assert report["statistics"]["total_incidents"] == 0


def test_sensitive_file_detection(scanner, tmp_path):
    file = create_log(
        tmp_path,
        [
            {
                "ip": "192.0.2.20",
                "path": "/.env",
                "status": 404,
            },
        ],
    )

    report = scanner.scan(file)

    assert report["statistics"]["total_incidents"] == 1
    assert report["incidents"][0]["severity"] == "MEDIUM"


def test_invalid_log(scanner, tmp_path):
    file = create_log(
        tmp_path,
        [
            "invalid log entry",
        ],
    )

    report = scanner.scan(file)

    assert report["statistics"]["invalid_logs"] == 1
    assert report["statistics"]["parsed_logs"] == 0


def test_blank_lines(scanner, tmp_path):
    file = create_log(
        tmp_path,
        [
            "",
            "",
            {
                "ip": "192.0.2.10",
                "path": "/home",
                "status": 200,
            },
        ],
    )

    report = scanner.scan(file)

    assert report["statistics"]["total_logs"] == 1


def test_oversized_log(scanner, tmp_path):
    file = create_log(
        tmp_path,
        [
            "A" * 70000,
        ],
    )

    report = scanner.scan(file)

    assert report["statistics"]["invalid_logs"] == 1


def test_threat_intelligence_match(tmp_path):
    cache = tmp_path / "feed.txt"
    cache.write_text("192.0.2.20\n")

    scanner = ThreatScanner(
        offline=True,
        save_database=False,
        cache_path=cache,
    )

    file = create_log(
        tmp_path,
        [
            {
                "ip": "192.0.2.20",
                "path": "/home",
                "status": 200,
            },
        ],
    )

    report = scanner.scan(file)

    assert report["statistics"]["flagged_ips"] == 1
    assert report["incidents"][0]["known_malicious"]


def test_database_integration(tmp_path):
    scanner = ThreatScanner(
        offline=True,
        save_database=True,
        cache_path=tmp_path / "feed.txt",
        db_path=tmp_path / "test.db",
    )

    file = create_log(
        tmp_path,
        [
            {
                "ip": "192.0.2.20",
                "path": "/.env",
                "status": 404,
            },
        ],
    )

    report = scanner.scan(file)

    assert report["metadata"]["database_id"] is not None
    assert (tmp_path / "test.db").exists()
