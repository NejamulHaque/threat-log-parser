import json
import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path


class IncidentDatabase:
    def __init__(self, db_path=None):
        root = Path(__file__).resolve().parents[1]

        self.db_path = Path(db_path or root / "data" / "threatlog.db")

        self.db_path.parent.mkdir(parents=True, exist_ok=True)

        self.initialize()

    def connect(self):
        connection = sqlite3.connect(self.db_path, timeout=10)

        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")

        return connection

    def initialize(self):
        with closing(self.connect()) as connection, connection:
            connection.executescript("""
                    CREATE TABLE IF NOT EXISTS scans (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        filename TEXT NOT NULL,
                        scanned_at TEXT NOT NULL,
                        total_logs INTEGER NOT NULL,
                        total_incidents INTEGER NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS incidents (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        scan_id INTEGER NOT NULL,
                        line_number INTEGER NOT NULL,
                        ip TEXT NOT NULL,
                        timestamp TEXT,
                        severity TEXT NOT NULL,
                        findings TEXT NOT NULL,
                        known_malicious INTEGER DEFAULT 0,
                        FOREIGN KEY (scan_id)
                            REFERENCES scans(id)
                            ON DELETE CASCADE
                    );

                    CREATE INDEX IF NOT EXISTS idx_incident_ip
                    ON incidents(ip);

                    CREATE INDEX IF NOT EXISTS idx_scan_id
                    ON incidents(scan_id);
                """)

    def save_scan(self, filename, total_logs, incidents):
        scanned_at = datetime.now(UTC).isoformat()

        with closing(self.connect()) as connection, connection:
            cursor = connection.execute(
                """
                    INSERT INTO scans (
                        filename, scanned_at,
                        total_logs, total_incidents
                    )
                    VALUES (?, ?, ?, ?)
                    """,
                (
                    Path(filename).name,
                    scanned_at,
                    total_logs,
                    len(incidents),
                ),
            )

            scan_id = cursor.lastrowid

            records = [
                (
                    scan_id,
                    incident["line_number"],
                    incident["ip"],
                    incident.get("timestamp", ""),
                    incident["severity"],
                    json.dumps(incident["findings"]),
                    int(incident.get("known_malicious", False)),
                )
                for incident in incidents
            ]

            connection.executemany(
                """
                    INSERT INTO incidents (
                        scan_id, line_number, ip,
                        timestamp, severity, findings,
                        known_malicious
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                records,
            )

        return scan_id

    def get_incidents(self, limit=100):
        limit = max(1, min(int(limit), 1000))

        with closing(self.connect()) as connection:
            rows = connection.execute(
                """
                SELECT * FROM incidents
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()

        results = []

        for row in rows:
            item = dict(row)
            item["findings"] = json.loads(item["findings"])
            item["known_malicious"] = bool(item["known_malicious"])

            results.append(item)

        return results

    def get_statistics(self):
        with closing(self.connect()) as connection:
            scans = connection.execute("SELECT COUNT(*) FROM scans").fetchone()[0]

            incidents = connection.execute("SELECT COUNT(*) FROM incidents").fetchone()[
                0
            ]

            unique_ips = connection.execute(
                "SELECT COUNT(DISTINCT ip) FROM incidents"
            ).fetchone()[0]

            total_logs = connection.execute(
                "SELECT COALESCE(SUM(total_logs), 0) FROM scans"
            ).fetchone()[0]

            severity_rows = connection.execute(
                """
                SELECT severity, COUNT(*) AS total
                FROM incidents
                GROUP BY severity
                """
            ).fetchall()

        return {
            "total_scans": scans,
            "total_logs": total_logs,
            "total_incidents": incidents,
            "unique_ips": unique_ips,
            "severity_distribution": {
                row["severity"]: row["total"] for row in severity_rows
            },
        }
