"""
ThreatLog SOC Platform
Security Audit Logging Engine

Author: Nejamul Haque
Version: 2.0.0
Stage: 7.4.1
"""

import ipaddress
import json
import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from typing import ClassVar


class AuditLogger:
    """Store and retrieve structured security audit events."""

    EVENT_SEVERITY: ClassVar[dict[str, str]] = {
        "LOGIN_SUCCESS": "INFO",
        "LOGIN_FAILED": "WARNING",
        "LOGOUT": "INFO",
        "ACCESS_DENIED": "WARNING",
        "CSRF_FAILED": "WARNING",
        "SCAN_STARTED": "INFO",
        "SCAN_COMPLETED": "INFO",
        "SCAN_FAILED": "ERROR",
        "REPORT_DOWNLOADED": "INFO",
        "RATE_LIMIT_EXCEEDED": "WARNING",
        "USER_CREATED": "INFO",
        "USER_DISABLED": "WARNING",
        "ROLE_CHANGED": "WARNING",
        "SYSTEM_ERROR": "ERROR",
    }

    VALID_SEVERITIES = frozenset({"INFO", "WARNING", "ERROR", "CRITICAL"})

    VALID_OUTCOMES = frozenset({"SUCCESS", "FAILURE", "DENIED", "UNKNOWN"})

    ALLOWED_METADATA = frozenset(
        {
            "scan_id",
            "report_format",
            "incident_count",
            "total_logs",
            "status_code",
            "target_user_id",
            "old_role",
            "new_role",
            "reason_code",
            "endpoint",
            "request_id",
        }
    )

    MAX_PAGE_SIZE = 200

    def __init__(self, db_path=None):
        default_path = Path(__file__).resolve().parents[2] / "data" / "threatlog.db"

        self.db_path = Path(db_path or default_path)

        self.db_path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        self.initialize()

    # ========================================================
    # DATABASE CONNECTION
    # ========================================================

    def connect(self):
        """Create a configured SQLite connection."""

        connection = sqlite3.connect(
            self.db_path,
            timeout=10,
        )

        connection.row_factory = sqlite3.Row

        connection.execute("PRAGMA foreign_keys = ON")

        return connection

    # ========================================================
    # DATABASE INITIALIZATION
    # ========================================================

    def initialize(self):
        """Create the audit table and indexes."""

        with closing(self.connect()) as connection, connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    severity TEXT NOT NULL CHECK (
                        severity IN (
                            'INFO',
                            'WARNING',
                            'ERROR',
                            'CRITICAL'
                        )
                    ),
                    user_id INTEGER,
                    username TEXT NOT NULL,
                    ip_address TEXT NOT NULL,
                    outcome TEXT NOT NULL CHECK (
                        outcome IN (
                            'SUCCESS',
                            'FAILURE',
                            'DENIED',
                            'UNKNOWN'
                        )
                    ),
                    message TEXT NOT NULL,
                    metadata TEXT NOT NULL DEFAULT '{}'
                );

                CREATE INDEX IF NOT EXISTS
                    idx_audit_timestamp
                    ON audit_logs(timestamp);

                CREATE INDEX IF NOT EXISTS
                    idx_audit_event_type
                    ON audit_logs(event_type);

                CREATE INDEX IF NOT EXISTS
                    idx_audit_user_id
                    ON audit_logs(user_id);

                CREATE INDEX IF NOT EXISTS
                    idx_audit_severity
                    ON audit_logs(severity);

                CREATE INDEX IF NOT EXISTS
                    idx_audit_ip_address
                    ON audit_logs(ip_address);
                """
            )

    # ========================================================
    # INPUT SANITIZATION
    # ========================================================

    @staticmethod
    def sanitize_text(value, max_length=250):
        """Remove control characters and limit text length."""

        if value is None:
            return ""

        text = str(value)

        cleaned = "".join(character for character in text if character.isprintable())

        return cleaned.strip()[:max_length]

    @staticmethod
    def normalize_ip(value):
        """Validate and normalize IPv4 or IPv6 addresses."""

        if not value:
            return "UNKNOWN"

        try:
            return str(ipaddress.ip_address(value))

        except (ValueError, TypeError):
            return "UNKNOWN"

    @classmethod
    def sanitize_metadata(cls, metadata):
        """Retain only approved metadata fields."""

        if not isinstance(metadata, dict):
            return {}

        sanitized = {}

        for key, value in metadata.items():
            if key not in cls.ALLOWED_METADATA:
                continue

            if isinstance(value, (bool, int)):
                sanitized[key] = value

            elif isinstance(value, str):
                sanitized[key] = cls.sanitize_text(
                    value,
                    max_length=200,
                )

        return sanitized

    # ========================================================
    # RECORD SECURITY EVENT
    # ========================================================

    def log(
        self,
        event_type,
        *,
        user_id=None,
        username="anonymous",
        ip_address=None,
        outcome="UNKNOWN",
        message="",
        severity=None,
        metadata=None,
    ):
        """Record an audit event and return its database ID."""

        event_type = str(event_type).upper()

        if event_type not in self.EVENT_SEVERITY:
            raise ValueError("Unsupported audit event type.")

        severity = (severity or self.EVENT_SEVERITY[event_type]).upper()

        if severity not in self.VALID_SEVERITIES:
            raise ValueError("Invalid audit severity.")

        outcome = str(outcome).upper()

        if outcome not in self.VALID_OUTCOMES:
            raise ValueError("Invalid audit outcome.")

        timestamp = datetime.now(UTC).isoformat()

        username = self.sanitize_text(username, max_length=32) or "anonymous"

        ip_address = self.normalize_ip(ip_address)

        message = self.sanitize_text(
            message,
            max_length=500,
        )

        safe_metadata = self.sanitize_metadata(metadata)

        metadata_json = json.dumps(
            safe_metadata,
            ensure_ascii=False,
            allow_nan=False,
        )

        with closing(self.connect()) as connection, connection:
            cursor = connection.execute(
                """
                INSERT INTO audit_logs (
                    timestamp,
                    event_type,
                    severity,
                    user_id,
                    username,
                    ip_address,
                    outcome,
                    message,
                    metadata
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    timestamp,
                    event_type,
                    severity,
                    user_id,
                    username,
                    ip_address,
                    outcome,
                    message,
                    metadata_json,
                ),
            )

            return cursor.lastrowid

    # ========================================================
    # ROW SERIALIZATION
    # ========================================================

    @staticmethod
    def serialize_row(row):
        """Convert a SQLite row into a dictionary."""

        event = dict(row)

        try:
            event["metadata"] = json.loads(event["metadata"])

        except (json.JSONDecodeError, TypeError):
            event["metadata"] = {}

        return event

    # ========================================================
    # RETRIEVE AUDIT LOGS
    # ========================================================

    def get_logs(
        self,
        *,
        page=1,
        limit=50,
        event_type=None,
        severity=None,
        username=None,
        outcome=None,
    ):
        """Retrieve paginated and filtered audit events."""

        page = max(1, min(int(page), 1_000_000))

        limit = max(
            1,
            min(int(limit), self.MAX_PAGE_SIZE),
        )

        offset = (page - 1) * limit

        conditions = []
        parameters = []

        if event_type:
            event_type = str(event_type).upper()

            if event_type not in self.EVENT_SEVERITY:
                raise ValueError("Invalid event filter.")

            conditions.append("event_type = ?")
            parameters.append(event_type)

        if severity:
            severity = str(severity).upper()

            if severity not in self.VALID_SEVERITIES:
                raise ValueError("Invalid severity filter.")

            conditions.append("severity = ?")
            parameters.append(severity)

        if username:
            conditions.append("username = ?")

            parameters.append(self.sanitize_text(username, 32))

        if outcome:
            outcome = str(outcome).upper()

            if outcome not in self.VALID_OUTCOMES:
                raise ValueError("Invalid outcome filter.")

            conditions.append("outcome = ?")
            parameters.append(outcome)

        where_clause = " WHERE " + " AND ".join(conditions) if conditions else ""

        # SQL fragments are generated exclusively from
        # fixed internal strings. User values are bound
        # using parameterized queries.

        count_query = "SELECT COUNT(*) FROM audit_logs" + where_clause

        select_query = (
            "SELECT * FROM audit_logs"
            + where_clause
            + " ORDER BY id DESC LIMIT ? OFFSET ?"
        )

        with closing(self.connect()) as connection, connection:
            total = connection.execute(
                count_query,  # nosec B608
                parameters,
            ).fetchone()[0]

            rows = connection.execute(
                select_query,  # nosec B608
                [*parameters, limit, offset],
            ).fetchall()

        return {
            "page": page,
            "limit": limit,
            "total": total,
            "total_pages": ((total + limit - 1) // limit),
            "events": [self.serialize_row(row) for row in rows],
        }

    # ========================================================
    # AUDIT STATISTICS
    # ========================================================

    def get_statistics(self):
        """Return aggregated security audit statistics."""

        with closing(self.connect()) as connection, connection:
            total_events = connection.execute(
                "SELECT COUNT(*) FROM audit_logs"
            ).fetchone()[0]

            severity_rows = connection.execute(
                """
                SELECT severity, COUNT(*) AS count
                FROM audit_logs
                GROUP BY severity
                """
            ).fetchall()

            event_rows = connection.execute(
                """
                SELECT event_type, COUNT(*) AS count
                FROM audit_logs
                GROUP BY event_type
                """
            ).fetchall()

        severity_distribution = {row["severity"]: row["count"] for row in severity_rows}

        event_distribution = {row["event_type"]: row["count"] for row in event_rows}

        return {
            "total_events": total_events,
            "successful_logins": event_distribution.get("LOGIN_SUCCESS", 0),
            "failed_logins": event_distribution.get("LOGIN_FAILED", 0),
            "access_denied": event_distribution.get("ACCESS_DENIED", 0),
            "csrf_failures": event_distribution.get("CSRF_FAILED", 0),
            "rate_limit_violations": event_distribution.get("RATE_LIMIT_EXCEEDED", 0),
            "severity_distribution": severity_distribution,
            "event_distribution": event_distribution,
        }
