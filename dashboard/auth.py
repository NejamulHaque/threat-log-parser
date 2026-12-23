
"""
ThreatLog SOC Platform
Secure Authentication and Session Management

Author: Nejamul Haque
Portfolio: https://nejamulhaque.vercel.app
Repository: https://github.com/NejamulHaque/threat-log-parser
Version: 2.0.0

Stages: 7.5.3 - 7.5.4
"""

import secrets
from datetime import timedelta

from flask import (
    Blueprint,
    current_app,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_login import (
    LoginManager,
    current_user,
    login_required,
    login_user,
    logout_user,
)

from dashboard.audit import record_event
from dashboard.rate_limit import (
    LOGIN_LIMIT,
    LOGOUT_LIMIT,
    get_ip_key,
    limiter,
)
from src.security.authentication import (
    AuthenticationManager,
)


# ============================================================
# AUTHENTICATION BLUEPRINT
# ============================================================

auth = Blueprint(
    "auth",
    __name__,
)

login_manager = LoginManager()


# ============================================================
# CSRF TOKEN MANAGEMENT
# ============================================================


def get_csrf_token():
    """Create or retrieve a session-bound CSRF token."""

    token = session.get("csrf_token")

    if (
        not isinstance(token, str)
        or len(token) != 64
        or not token.isascii()
    ):

        token = secrets.token_hex(32)

        session["csrf_token"] = token

    return token


def valid_csrf_token(token):
    """Validate a CSRF token using constant-time comparison."""

    expected = session.get("csrf_token")

    if (
        not isinstance(expected, str)
        or not isinstance(token, str)
        or len(expected) != 64
        or len(token) != 64
        or not expected.isascii()
        or not token.isascii()
    ):

        return False

    return secrets.compare_digest(
        expected,
        token,
    )


# ============================================================
# USER LOADER
# ============================================================


@login_manager.user_loader
def load_user(user_id):
    """Load an active user from the authentication database."""

    try:

        user_id = int(user_id)

    except (ValueError, TypeError):

        return None

    manager = current_app.extensions[
        "threatlog_auth"
    ]

    user = manager.get_user(user_id)

    if user is None or not user.is_active:

        return None

    return user


# ============================================================
# UNAUTHORIZED REQUEST HANDLER
# ============================================================


@login_manager.unauthorized_handler
def unauthorized():
    """Reject unauthenticated protected requests."""

    is_api = request.path.startswith(
        "/api/"
    )

    record_event(
        "ACCESS_DENIED",
        outcome="DENIED",
        message="Authentication required.",
        metadata={
            "reason_code": "AUTHENTICATION_REQUIRED",

            "status_code": (
                401 if is_api else 302
            ),
        },
    )

    if is_api:

        return jsonify(
            {
                "error": "Authentication required.",
                "code": "AUTHENTICATION_REQUIRED",
            }
        ), 401

    return redirect(
        url_for("auth.login")
    )


# ============================================================
# LOGIN ROUTE
# ============================================================


@auth.route(
    "/login",
    methods=["GET", "POST"],
)
@limiter.limit(
    LOGIN_LIMIT,
    key_func=get_ip_key,
    methods=["POST"],
)
def login():
    """Authenticate users and establish secure sessions."""

    # --------------------------------------------------------
    # Already authenticated
    # --------------------------------------------------------

    if current_user.is_authenticated:

        return redirect(
            url_for("index")
        )

    # --------------------------------------------------------
    # Login form
    # --------------------------------------------------------

    if request.method == "GET":

        return render_template(
            "auth/login.html",
            csrf_token=get_csrf_token(),
            error=None,
        )

    # --------------------------------------------------------
    # CSRF validation
    # --------------------------------------------------------

    submitted_token = request.form.get(
        "csrf_token",
        "",
    )

    if not valid_csrf_token(
        submitted_token
    ):

        record_event(
            "CSRF_FAILED",
            outcome="DENIED",
            message="Login CSRF validation failed.",
            metadata={
                "reason_code": "INVALID_CSRF_TOKEN",
                "status_code": 400,
            },
        )

        return render_template(
            "auth/login.html",

            csrf_token=get_csrf_token(),

            error=(
                "Invalid security token. "
                "Please try again."
            ),
        ), 400

    # --------------------------------------------------------
    # Read credentials
    # --------------------------------------------------------

    username = request.form.get(
        "username",
        "",
    )

    password = request.form.get(
        "password",
        "",
    )

    manager = current_app.extensions[
        "threatlog_auth"
    ]

    # --------------------------------------------------------
    # Verify credentials
    # --------------------------------------------------------

    user = manager.authenticate(
        username,
        password,
    )

    # --------------------------------------------------------
    # Invalid authentication
    # --------------------------------------------------------

    if user is None or not user.is_active:

        record_event(
            "LOGIN_FAILED",
            outcome="FAILURE",
            message="Authentication failed.",
            metadata={
                "reason_code": "INVALID_CREDENTIALS",
                "status_code": 401,
            },
        )

        return render_template(
            "auth/login.html",

            csrf_token=get_csrf_token(),

            error="Invalid username or password.",
        ), 401

    # --------------------------------------------------------
    # Session fixation protection
    # --------------------------------------------------------

    session.clear()

    current_app.session_interface.rotate(
        session
    )

    # --------------------------------------------------------
    # Establish authenticated session
    # --------------------------------------------------------

    authenticated = login_user(
        user,
        remember=False,
        fresh=True,
    )

    if not authenticated:

        current_app.session_interface.revoke(
            session.sid
        )

        session.clear()

        record_event(
            "LOGIN_FAILED",
            outcome="FAILURE",
            message="Unable to establish authenticated session.",
            metadata={
                "reason_code": "SESSION_CREATION_FAILED",
                "status_code": 401,
            },
        )

        return render_template(
            "auth/login.html",

            csrf_token=get_csrf_token(),

            error="Unable to sign in.",
        ), 401

    session.permanent = True

    # --------------------------------------------------------
    # Rotate CSRF token after authentication
    # --------------------------------------------------------

    session["csrf_token"] = (
        secrets.token_hex(32)
    )

    # --------------------------------------------------------
    # Successful authentication audit
    # --------------------------------------------------------

    record_event(
        "LOGIN_SUCCESS",
        outcome="SUCCESS",
        message="User authentication successful.",
        actor=user,
        metadata={
            "status_code": 302,
        },
    )

    return redirect(
        url_for("index")
    )


# ============================================================
# LOGOUT ROUTE
# ============================================================


@auth.post("/logout")
@login_required
@limiter.limit(LOGOUT_LIMIT)
def logout():
    """Revoke the current server-side session."""

    # --------------------------------------------------------
    # CSRF validation
    # --------------------------------------------------------

    submitted_token = request.form.get(
        "csrf_token",
        "",
    )

    if not valid_csrf_token(
        submitted_token
    ):

        record_event(
            "CSRF_FAILED",
            outcome="DENIED",
            message="Logout CSRF validation failed.",
            metadata={
                "reason_code": "INVALID_CSRF_TOKEN",
                "status_code": 400,
            },
        )

        return (
            "Invalid CSRF token.",
            400,
        )

    # --------------------------------------------------------
    # Preserve authenticated actor for auditing
    # --------------------------------------------------------

    actor = current_user._get_current_object()

    # --------------------------------------------------------
    # Revoke server-side session
    # --------------------------------------------------------

    current_app.session_interface.revoke(
        session.sid
    )

    # --------------------------------------------------------
    # Clear authentication state
    # --------------------------------------------------------

    logout_user()

    session.clear()

    # --------------------------------------------------------
    # Logout audit event
    # --------------------------------------------------------

    record_event(
        "LOGOUT",
        outcome="SUCCESS",
        message="User session revoked successfully.",
        actor=actor,
        metadata={
            "status_code": 302,
        },
    )

    return redirect(
        url_for("auth.login")
    )


# ============================================================
# AUTHENTICATION INITIALIZATION
# ============================================================


def init_auth(app):
    """Initialize application authentication security."""

    # --------------------------------------------------------
    # Cookie security configuration
    # --------------------------------------------------------

    app.config.update(

        SESSION_COOKIE_HTTPONLY=True,

        SESSION_COOKIE_SAMESITE="Strict",

        SESSION_REFRESH_EACH_REQUEST=False,

        PERMANENT_SESSION_LIFETIME=timedelta(
            seconds=app.config.get(
                "SESSION_ABSOLUTE_TIMEOUT",
                1800,
            )
        ),

        REMEMBER_COOKIE_HTTPONLY=True,

        REMEMBER_COOKIE_SAMESITE="Strict",

        REMEMBER_COOKIE_SECURE=app.config.get(
            "SESSION_COOKIE_SECURE",
            False,
        ),
    )

    # --------------------------------------------------------
    # Authentication database
    # --------------------------------------------------------

    manager = AuthenticationManager(
        db_path=app.config["DATABASE_PATH"]
    )

    app.extensions[
        "threatlog_auth"
    ] = manager

    # --------------------------------------------------------
    # Flask-Login initialization
    # --------------------------------------------------------

    login_manager.init_app(app)

    login_manager.login_view = "auth.login"

    login_manager.session_protection = "strong"

    # --------------------------------------------------------
    # Register authentication routes
    # --------------------------------------------------------

    app.register_blueprint(auth)

    # --------------------------------------------------------
    # Default-deny authentication policy
    # --------------------------------------------------------

    @app.before_request
    def enforce_authentication():
        """Protect all routes except explicit public routes."""

        public_endpoints = {
            "auth.login",
            "static",
        }

        if request.endpoint in public_endpoints:

            return None

        # Public container health endpoint.

        if (
            request.endpoint == "health"
            and request.method in ("GET", "HEAD")
        ):

            return None

        # Reject unauthenticated requests.

        if not current_user.is_authenticated:

            return login_manager.unauthorized()

        # Reject inactive accounts.

        if not current_user.is_active:

            current_app.session_interface.revoke(
                session.sid
            )

            logout_user()

            session.clear()

            return login_manager.unauthorized()

        return None
