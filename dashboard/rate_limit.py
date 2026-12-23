"""
ThreatLog SOC Platform
Advanced Rate Limiting Engine

Author: Nejamul Haque
Version: 2.0.0
Stage: 7.4.4
"""

from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_login import current_user

# ============================================================
# RATE LIMIT POLICIES
# ============================================================

LOGIN_LIMIT = "5 per minute; 30 per hour"

DASHBOARD_LIMIT = "60 per minute"

SCAN_LIMIT = "5 per minute; 30 per hour"

STATISTICS_LIMIT = "60 per minute"

INCIDENTS_LIMIT = "60 per minute"

REPORT_LIMIT = "20 per minute"

LOGOUT_LIMIT = "10 per minute"

AUDIT_LIMIT = "30 per minute"


# ============================================================
# CLIENT IDENTIFICATION
# ============================================================


def get_client_key():
    """Identify authenticated users or anonymous IP addresses."""

    if current_user.is_authenticated:
        return f"user:{current_user.get_id()}"

    return f"ip:{get_remote_address()}"


def get_ip_key():
    """Identify a client using its request IP address."""

    return f"ip:{get_remote_address()}"


# ============================================================
# LIMITER INITIALIZATION
# ============================================================


limiter = Limiter(
    key_func=get_client_key,
    default_limits=[],
    strategy="fixed-window",
)


def init_rate_limiting(app):
    """Initialize configurable application rate limiting."""

    app.config.setdefault(
        "RATELIMIT_STORAGE_URI",
        "memory://",
    )

    app.config.setdefault(
        "RATELIMIT_HEADERS_ENABLED",
        True,
    )

    app.config.setdefault(
        "RATELIMIT_ENABLED",
        True,
    )

    app.config.setdefault(
        "RATELIMIT_SWALLOW_ERRORS",
        False,
    )

    limiter.init_app(app)
