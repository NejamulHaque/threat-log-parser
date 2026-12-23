"""
ThreatLog SOC Platform
Administrative Security Audit Center

Author: Nejamul Haque
Version: 2.0.0
Stage: 7.4.5
"""

from flask import (
    Blueprint,
    current_app,
    jsonify,
    render_template,
    request,
)

from dashboard.auth import get_csrf_token
from dashboard.rate_limit import AUDIT_LIMIT, limiter
from src.security.authorization import require_permission

admin = Blueprint("admin", __name__)


def get_audit_logger():
    """Retrieve the configured audit engine."""

    return current_app.extensions["threatlog_audit"]


@admin.get("/admin/audit")
@require_permission("audit:view")
@limiter.limit(AUDIT_LIMIT)
def audit_dashboard():
    """Render the administrator-only audit dashboard."""

    logger = get_audit_logger()

    return render_template(
        "admin/audit_logs.html",
        csrf_token=get_csrf_token(),
        event_types=sorted(logger.EVENT_SEVERITY),
        severities=sorted(logger.VALID_SEVERITIES),
        outcomes=sorted(logger.VALID_OUTCOMES),
    )


@admin.get("/api/admin/audit/statistics")
@require_permission("audit:view")
@limiter.limit(AUDIT_LIMIT)
def audit_statistics():
    """Return cumulative security audit statistics."""

    logger = get_audit_logger()

    return jsonify(logger.get_statistics())


@admin.get("/api/admin/audit/logs")
@require_permission("audit:view")
@limiter.limit(AUDIT_LIMIT)
def audit_logs():
    """Return filtered and paginated security events."""

    page = request.args.get(
        "page",
        default=1,
        type=int,
    )

    limit = request.args.get(
        "limit",
        default=25,
        type=int,
    )

    page = max(1, min(page, 1000000))
    limit = max(1, min(limit, 100))

    event_type = request.args.get(
        "event_type",
        "",
    ).strip()

    severity = request.args.get(
        "severity",
        "",
    ).strip()

    username = request.args.get(
        "username",
        "",
    ).strip()

    outcome = request.args.get(
        "outcome",
        "",
    ).strip()

    if len(username) > 32:
        return jsonify({"error": "Invalid username filter."}), 400

    logger = get_audit_logger()

    try:
        result = logger.get_logs(
            page=page,
            limit=limit,
            event_type=event_type or None,
            severity=severity or None,
            username=username or None,
            outcome=outcome or None,
        )

    except ValueError:
        return jsonify({"error": "Invalid audit filter."}), 400

    return jsonify(result)


def init_admin(app):
    """Register administrative application routes."""

    app.register_blueprint(admin)
