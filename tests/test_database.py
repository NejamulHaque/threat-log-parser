from src.database import IncidentDatabase


def test_database_creation(tmp_path):
    path = tmp_path / "test.db"

    database = IncidentDatabase(path)

    assert path.exists()
    assert database.get_statistics()["total_scans"] == 0


def test_save_scan(tmp_path):
    database = IncidentDatabase(tmp_path / "test.db")

    incidents = [
        {
            "line_number": 1,
            "ip": "192.0.2.10",
            "timestamp": "2026-12-23",
            "severity": "HIGH",
            "findings": [{"attack_type": "SQL Injection"}],
            "known_malicious": False,
        }
    ]

    scan_id = database.save_scan(
        "sample.log",
        10,
        incidents,
    )

    assert scan_id == 1

    records = database.get_incidents()

    assert len(records) == 1
    assert records[0]["severity"] == "HIGH"

    stats = database.get_statistics()

    assert stats["total_scans"] == 1
    assert stats["total_logs"] == 10
    assert stats["total_incidents"] == 1
    assert stats["unique_ips"] == 1


def test_empty_scan(tmp_path):
    database = IncidentDatabase(tmp_path / "test.db")

    database.save_scan("clean.log", 20, [])

    stats = database.get_statistics()

    assert stats["total_logs"] == 20
    assert stats["total_incidents"] == 0
