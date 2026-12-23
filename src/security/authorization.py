"""
ThreatLog SOC Platform
Role-Based Access Control and Audit Integration
"""

from functools import wraps
from types import MappingProxyType

from flask import abort, jsonify, request
from flask_login import current_user

# ============================================================
# ROLE PERMISSIONS
# ============================================================


ROLE_PERMISSIONS = MappingProxyType(
    {
        "admin": frozenset(
            {
                "dashboard:view",
                "statistics:view",
                "incidents:view",
                "logs:scan",
                "reports:generate",
                "reports:download",
                "users:manage",
                "audit:view",
                "settings:manage",
            }
        ),
        "analyst": frozenset(
            {
                "dashboard:view",
                "statistics:view",
                "incidents:view",
                "logs:scan",
                "reports:generate",
                "reports:download",
            }
        ),
        "viewer": frozenset(
            {
                "dashboard:view",
                "statistics:view",
                "incidents:view",
            }
        ),
    }
)


def get_permissions(role):
    """Return permissions associated with a role."""

    return ROLE_PERMISSIONS.get(
        role,
        frozenset(),
    )


def has_permission(role, permission):
    """Check whether a role has a permission."""

    return permission in get_permissions(role)


# ============================================================
# SECURITY AUDIT
# ============================================================


def audit_access_denied(reason_code, status_code):
    """Record a permission violation."""

    from dashboard.audit import record_event

    record_event(
        "ACCESS_DENIED",
        outcome="DENIED",
        message="Resource access denied.",
        metadata={
            "reason_code": reason_code,
            "status_code": status_code,
        },
    )


# ============================================================
# PERMISSION DECORATOR
# ============================================================


def require_permission(*permissions):
    """Require all specified permissions."""

    if not permissions:
        raise ValueError("At least one permission is required.")

    def decorator(function):

        @wraps(function)
        def wrapper(*args, **kwargs):

            if not current_user.is_authenticated:
                audit_access_denied(
                    "AUTHENTICATION_REQUIRED",
                    401,
                )

                if request.path.startswith("/api/"):
                    return jsonify({"error": ("Authentication required.")}), 401

                abort(401)

            if not current_user.is_active:
                audit_access_denied(
                    "INACTIVE_ACCOUNT",
                    403,
                )

                abort(403)

            authorized = all(
                has_permission(
                    current_user.role,
                    permission,
                )
                for permission in permissions
            )

            if not authorized:
                audit_access_denied(
                    "INSUFFICIENT_PERMISSIONS",
                    403,
                )

                if request.path.startswith("/api/"):
                    return jsonify({"error": ("Insufficient permissions.")}), 403

                abort(403)

            return function(*args, **kwargs)

        return wrapper

    return decorator


# ============================================================
# TEMPLATE PERMISSIONS
# ============================================================


def register_authorization(app):
    """Expose permission checks to Jinja templates."""

    @app.context_processor
    def inject_permissions():

        def can(permission):

            return (
                current_user.is_authenticated
                and current_user.is_active
                and has_permission(
                    current_user.role,
                    permission,
                )
            )

        return {"can": can}
