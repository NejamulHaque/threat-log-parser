"""Flask security audit integration for ThreatLog."""

import sqlite3

from flask import current_app, has_request_context, request
from flask_login import current_user

from src.security.audit import AuditLogger


def init_audit(app):
    """Initialize the application audit logger."""

    app.extensions["threatlog_audit"] = AuditLogger(db_path=app.config["DATABASE_PATH"])


def record_event(
    event_type,
    *,
    outcome="UNKNOWN",
    message="",
    metadata=None,
    actor=None,
):
    """Record a structured application security event."""

    logger = current_app.extensions["threatlog_audit"]

    user_id = None
    username = "anonymous"
    ip_address = None

    safe_metadata = dict(metadata or {})

    if has_request_context():
        ip_address = request.remote_addr

        safe_metadata["endpoint"] = request.endpoint or "unknown"

        if actor is None:
            actor = current_user

    if actor is not None and actor.is_authenticated:
        user_id = actor.id
        username = actor.username

    try:
        return logger.log(
            event_type,
            user_id=user_id,
            username=username,
            ip_address=ip_address,
            outcome=outcome,
            message=message,
            metadata=safe_metadata,
        )

    except (sqlite3.Error, ValueError, OSError):
        current_app.logger.exception("Security audit recording failed.")

        return None
