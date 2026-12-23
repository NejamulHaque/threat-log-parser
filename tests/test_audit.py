"""Automated tests for the ThreatLog audit logging engine."""

import sqlite3
from datetime import datetime

import pytest

from src.security.audit import AuditLogger


@pytest.fixture
def audit(tmp_path):
    return AuditLogger(db_path=tmp_path / "test_audit.db")


def test_database_creation(audit):
    assert audit.db_path.exists()


def test_record_login_success(audit):
    event_id = audit.log(
        "LOGIN_SUCCESS",
        user_id=1,
        username="admin",
        ip_address="192.0.2.10",
        outcome="SUCCESS",
        message="Authentication successful.",
    )

    assert event_id > 0

    event = audit.get_logs()["events"][0]

    assert event["event_type"] == "LOGIN_SUCCESS"
    assert event["username"] == "admin"
    assert event["severity"] == "INFO"
    assert event["outcome"] == "SUCCESS"


def test_failed_login_severity(audit):
    audit.log(
        "LOGIN_FAILED",
        username="unknown",
        outcome="FAILURE",
    )

    event = audit.get_logs()["events"][0]

    assert event["severity"] == "WARNING"


def test_anonymous_event(audit):
    audit.log("ACCESS_DENIED")

    event = audit.get_logs()["events"][0]

    assert event["username"] == "anonymous"
    assert event["user_id"] is None


def test_invalid_event_type(audit):
    with pytest.raises(ValueError):
        audit.log("INVALID_EVENT")


def test_invalid_severity(audit):
    with pytest.raises(ValueError):
        audit.log(
            "LOGIN_SUCCESS",
            severity="INVALID",
        )


def test_invalid_outcome(audit):
    with pytest.raises(ValueError):
        audit.log(
            "LOGIN_SUCCESS",
            outcome="INVALID",
        )


def test_ipv4_address(audit):
    audit.log(
        "LOGIN_SUCCESS",
        ip_address="192.0.2.10",
    )

    event = audit.get_logs()["events"][0]

    assert event["ip_address"] == "192.0.2.10"


def test_ipv6_address(audit):
    audit.log(
        "LOGIN_SUCCESS",
        ip_address="2001:db8::1",
    )

    event = audit.get_logs()["events"][0]

    assert event["ip_address"] == "2001:db8::1"


def test_invalid_ip_address(audit):
    audit.log(
        "LOGIN_FAILED",
        ip_address="invalid-address",
    )

    event = audit.get_logs()["events"][0]

    assert event["ip_address"] == "UNKNOWN"


def test_metadata_allowlist(audit):
    audit.log(
        "SCAN_COMPLETED",
        metadata={
            "incident_count": 5,
            "total_logs": 10,
            "unapproved_field": "sensitive-value",
            "session_cookie": "synthetic-cookie",
        },
    )

    metadata = audit.get_logs()["events"][0]["metadata"]

    assert metadata["incident_count"] == 5
    assert metadata["total_logs"] == 10

    assert "unapproved_field" not in metadata
    assert "session_cookie" not in metadata


def test_control_character_removal(audit):
    audit.log(
        "LOGIN_FAILED",
        username="test\nuser",
        message="Failed\r\nLogin",
    )

    event = audit.get_logs()["events"][0]

    assert "\n" not in event["username"]
    assert "\r" not in event["message"]
    assert "\n" not in event["message"]


def test_message_length_limit(audit):
    audit.log(
        "SYSTEM_ERROR",
        message="A" * 1000,
    )

    event = audit.get_logs()["events"][0]

    assert len(event["message"]) == 500


def test_username_length_limit(audit):
    audit.log(
        "LOGIN_FAILED",
        username="A" * 100,
    )

    event = audit.get_logs()["events"][0]

    assert len(event["username"]) == 32


def test_event_filter(audit):
    audit.log("LOGIN_SUCCESS")
    audit.log("LOGIN_FAILED")
    audit.log("LOGOUT")

    result = audit.get_logs(event_type="LOGIN_FAILED")

    assert result["total"] == 1
    assert result["events"][0]["event_type"] == "LOGIN_FAILED"


def test_severity_filter(audit):
    audit.log("LOGIN_SUCCESS")
    audit.log("ACCESS_DENIED")

    result = audit.get_logs(severity="WARNING")

    assert result["total"] == 1


def test_username_filter(audit):
    audit.log(
        "LOGIN_SUCCESS",
        username="admin",
    )

    audit.log(
        "LOGIN_SUCCESS",
        username="analyst",
    )

    result = audit.get_logs(username="admin")

    assert result["total"] == 1


def test_outcome_filter(audit):
    audit.log(
        "LOGIN_SUCCESS",
        outcome="SUCCESS",
    )

    audit.log(
        "LOGIN_FAILED",
        outcome="FAILURE",
    )

    result = audit.get_logs(outcome="FAILURE")

    assert result["total"] == 1


def test_pagination(audit):
    for _ in range(12):
        audit.log("LOGIN_SUCCESS")

    result = audit.get_logs(
        page=2,
        limit=5,
    )

    assert result["total"] == 12
    assert result["total_pages"] == 3
    assert len(result["events"]) == 5


def test_page_size_limit(audit):
    result = audit.get_logs(limit=10000)

    assert result["limit"] == 200


def test_newest_events_first(audit):
    first = audit.log("LOGIN_SUCCESS")
    second = audit.log("LOGOUT")

    events = audit.get_logs()["events"]

    assert events[0]["id"] == second
    assert events[1]["id"] == first


def test_empty_audit_logs(audit):
    result = audit.get_logs()

    assert result["total"] == 0
    assert result["events"] == []


def test_statistics(audit):
    audit.log("LOGIN_SUCCESS")
    audit.log("LOGIN_FAILED")
    audit.log("ACCESS_DENIED")
    audit.log("CSRF_FAILED")
    audit.log("RATE_LIMIT_EXCEEDED")

    statistics = audit.get_statistics()

    assert statistics["total_events"] == 5
    assert statistics["successful_logins"] == 1
    assert statistics["failed_logins"] == 1
    assert statistics["access_denied"] == 1
    assert statistics["csrf_failures"] == 1
    assert statistics["rate_limit_violations"] == 1


def test_timestamp_contains_timezone(audit):
    audit.log("LOGIN_SUCCESS")

    event = audit.get_logs()["events"][0]

    timestamp = datetime.fromisoformat(event["timestamp"])

    assert timestamp.tzinfo is not None


def test_sql_injection_is_treated_as_data(audit):
    audit.log(
        "LOGIN_FAILED",
        username="' OR 1=1 --",
    )

    result = audit.get_logs(username="' OR 1=1 --")

    assert result["total"] == 1

    with sqlite3.connect(audit.db_path) as connection:
        count = connection.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0]

    assert count == 1


def test_database_persistence(audit):
    audit.log("LOGIN_SUCCESS")

    reopened = AuditLogger(db_path=audit.db_path)

    assert reopened.get_logs()["total"] == 1


@pytest.mark.parametrize(
    "filters",
    [
        {"event_type": "INVALID"},
        {"severity": "INVALID"},
        {"outcome": "INVALID"},
    ],
)
def test_invalid_filters(audit, filters):
    with pytest.raises(ValueError):
        audit.get_logs(**filters)
