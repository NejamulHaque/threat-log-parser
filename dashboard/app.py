
"""
ThreatLog SOC Platform
Secure Flask Application

Author: Nejamul Haque
Portfolio: https://nejamulhaque.vercel.app
Repository: https://github.com/NejamulHaque/threat-log-parser
Version: 2.0.0

Stages: 7.5.2 - 7.5.5
"""

import os
import secrets
import tempfile
from pathlib import Path
from uuid import UUID, uuid4

from flask import (
    Flask,
    abort,
    jsonify,
    render_template,
    request,
    send_from_directory,
)
from werkzeug.exceptions import HTTPException

from dashboard.admin import init_admin
from dashboard.audit import init_audit, record_event
from dashboard.auth import (
    get_csrf_token,
    init_auth,
    valid_csrf_token,
)
from dashboard.rate_limit import (
    DASHBOARD_LIMIT,
    INCIDENTS_LIMIT,
    REPORT_LIMIT,
    SCAN_LIMIT,
    STATISTICS_LIMIT,
    init_rate_limiting,
    limiter,
)
from src.database import IncidentDatabase
from src.reporter import ReportGenerator
from src.scanner import ThreatScanner
from src.security.authorization import (
    register_authorization,
    require_permission,
)
from src.security.concurrency import ScanGate
from src.security.sessions import init_sessions
from src.security.validators import (
    UploadValidationError,
    UploadValidator,
)


# ============================================================
# APPLICATION CONSTANTS
# ============================================================

ROOT = Path(__file__).resolve().parent.parent

VERSION = "2.0.0"

MAX_UPLOAD_SIZE = UploadValidator.MAX_FILE_SIZE

MAX_REQUEST_SIZE = MAX_UPLOAD_SIZE + (64 * 1024)

REPORT_EXTENSIONS = frozenset(
    {".json", ".csv", ".html"}
)


# ============================================================
# APPLICATION FACTORY
# ============================================================


def create_app(test_config=None):
    """Create and configure the ThreatLog application."""

    app = Flask(__name__)

    # ========================================================
    # APPLICATION CONFIGURATION
    # ========================================================

    app.config.from_mapping(

        SECRET_KEY=(
            os.environ.get("THREATLOG_SECRET")
            or secrets.token_hex(32)
        ),

        DATABASE_PATH=ROOT / "data" / "threatlog.db",

        REPORT_DIR=ROOT / "reports",

        CACHE_PATH=ROOT / "data" / "threat_feed.txt",

        # Upload security

        MAX_CONTENT_LENGTH=MAX_REQUEST_SIZE,

        MAX_FORM_MEMORY_SIZE=256 * 1024,

        MAX_FORM_PARTS=10,

        MAX_CONCURRENT_SCANS=1,

        # Session security

        SESSION_COOKIE_NAME="threatlog_session",

        SESSION_COOKIE_HTTPONLY=True,

        SESSION_COOKIE_SAMESITE="Strict",

        SESSION_COOKIE_SECURE=(
            os.environ.get("THREATLOG_HTTPS") == "1"
        ),

        SESSION_IDLE_TIMEOUT=900,

        SESSION_ABSOLUTE_TIMEOUT=1800,

        SESSION_REFRESH_EACH_REQUEST=False,

        # Rate limiting

        RATELIMIT_STORAGE_URI=os.environ.get(
            "THREATLOG_RATE_LIMIT_STORAGE",
            "memory://",
        ),

        RATELIMIT_HEADERS_ENABLED=True,

        RATELIMIT_ENABLED=True,

        RATELIMIT_SWALLOW_ERRORS=False,
    )

    if test_config is not None:

        app.config.update(test_config)

    # ========================================================
    # STORAGE INITIALIZATION
    # ========================================================

    database_path = Path(
        app.config["DATABASE_PATH"]
    )

    report_dir = Path(
        app.config["REPORT_DIR"]
    )

    cache_path = Path(
        app.config["CACHE_PATH"]
    )

    database_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    report_dir.mkdir(
        parents=True,
        exist_ok=True,
    )

    cache_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    database = IncidentDatabase(
        db_path=database_path
    )

    app.extensions["threatlog_database"] = database

    # ========================================================
    # SECURITY INITIALIZATION
    # ========================================================

    init_audit(app)

    init_sessions(app)

    init_auth(app)

    init_rate_limiting(app)

    register_authorization(app)

    init_admin(app)

    # ========================================================
    # CONCURRENT SCAN PROTECTION
    # ========================================================

    scan_gate = ScanGate(
        app.config["MAX_CONCURRENT_SCANS"]
    )

    app.extensions[
        "threatlog_scan_gate"
    ] = scan_gate

    # ========================================================
    # SECURITY RESPONSE HEADERS
    # ========================================================

    @app.after_request
    def apply_security_headers(response):
        """Apply defensive HTTP response headers."""

        response.headers[
            "X-Content-Type-Options"
        ] = "nosniff"

        response.headers[
            "X-Frame-Options"
        ] = "DENY"

        response.headers[
            "Referrer-Policy"
        ] = "no-referrer"

        response.headers[
            "Cache-Control"
        ] = "no-store"

        response.headers[
            "Permissions-Policy"
        ] = (
            "camera=(), "
            "microphone=(), "
            "geolocation=()"
        )

        response.headers[
            "Content-Security-Policy"
        ] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self'; "
            "img-src 'self' data:; "
            "font-src 'self'; "
            "connect-src 'self'; "
            "object-src 'none'; "
            "frame-ancestors 'none'; "
            "base-uri 'none'; "
            "form-action 'self'"
        )

        if app.config["SESSION_COOKIE_SECURE"]:

            response.headers[
                "Strict-Transport-Security"
            ] = "max-age=31536000"

        return response

    # ========================================================
    # MAIN DASHBOARD
    # ========================================================

    @app.get("/")
    @require_permission("dashboard:view")
    @limiter.limit(DASHBOARD_LIMIT)
    def index():
        """Render the authenticated SOC dashboard."""

        return render_template(
            "index.html",
            csrf_token=get_csrf_token(),
        )

    # ========================================================
    # PUBLIC HEALTH CHECK
    # ========================================================

    @app.get("/api/health")
    @limiter.exempt
    def health():
        """Public application health endpoint."""

        return jsonify(
            {
                "status": "online",
                "version": VERSION,
                "service": "ThreatLog",
            }
        )

    # ========================================================
    # SECURITY STATISTICS
    # ========================================================

    @app.get("/api/statistics")
    @require_permission("statistics:view")
    @limiter.limit(STATISTICS_LIMIT)
    def statistics():
        """Return cumulative security statistics."""

        return jsonify(
            database.get_statistics()
        )

    # ========================================================
    # SECURITY INCIDENTS
    # ========================================================

    @app.get("/api/incidents")
    @require_permission("incidents:view")
    @limiter.limit(INCIDENTS_LIMIT)
    def incidents():
        """Return recent security incidents."""

        limit = request.args.get(
            "limit",
            default=100,
            type=int,
        )

        limit = max(
            1,
            min(limit, 1000),
        )

        return jsonify(
            database.get_incidents(
                limit=limit
            )
        )

    # ========================================================
    # SECURE LOG UPLOAD AND SCANNING
    # ========================================================

    @app.post("/api/scan")
    @require_permission(
        "logs:scan",
        "reports:generate",
    )
    @limiter.limit(SCAN_LIMIT)
    def scan():
        """Validate and analyze uploaded security logs."""

        request_id = str(uuid4())

        # ----------------------------------------------------
        # Centralized rejection handling
        # ----------------------------------------------------

        def reject(
            message,
            code,
            status=400,
        ):

            record_event(
                "SCAN_FAILED",
                outcome="FAILURE",
                message="Security log processing rejected.",
                metadata={
                    "request_id": request_id,
                    "reason_code": code,
                    "status_code": status,
                },
            )

            return jsonify(
                {
                    "error": message,
                    "code": code,
                }
            ), status

        # ----------------------------------------------------
        # CSRF protection
        # ----------------------------------------------------

        if not valid_csrf_token(
            request.headers.get(
                "X-CSRF-Token"
            )
        ):

            record_event(
                "CSRF_FAILED",
                outcome="DENIED",
                message="Scan CSRF validation failed.",
                metadata={
                    "request_id": request_id,
                    "reason_code": "INVALID_CSRF_TOKEN",
                    "status_code": 403,
                },
            )

            return jsonify(
                {
                    "error": "Invalid CSRF token.",
                    "code": "INVALID_CSRF_TOKEN",
                }
            ), 403

        # ----------------------------------------------------
        # Concurrent scan protection
        # ----------------------------------------------------

        with scan_gate.acquire() as acquired:

            if not acquired:

                response, status = reject(
                    "Scanner is busy. Try again later.",
                    "SCAN_BUSY",
                    503,
                )

                response.headers[
                    "Retry-After"
                ] = "5"

                return response, status

            # ------------------------------------------------
            # Upload validation
            # ------------------------------------------------

            try:

                uploaded_files = (
                    request.files.getlist("file")
                )

                if not uploaded_files:

                    return reject(
                        "No log file provided.",
                        "MISSING_FILE",
                    )

                if (
                    len(uploaded_files) != 1
                    or len(request.files) != 1
                ):

                    return reject(
                        "Only one log file is allowed.",
                        "MULTIPLE_FILES",
                    )

                uploaded = uploaded_files[0]

                validated = UploadValidator.validate(
                    uploaded.filename or "",
                    uploaded.stream,
                )

            except UploadValidationError as error:

                status = (
                    413
                    if error.code == "FILE_TOO_LARGE"
                    else 400
                )

                return reject(
                    str(error),
                    error.code,
                    status,
                )

            except HTTPException:

                # Preserve Flask's HTTP error handling.
                raise

            except (OSError, ValueError):

                app.logger.exception(
                    "Upload validation failed."
                )

                return reject(
                    "Unable to validate uploaded file.",
                    "FILE_READ_ERROR",
                    400,
                )

            # ------------------------------------------------
            # Temporary file processing
            # ------------------------------------------------

            try:

                with tempfile.TemporaryDirectory(
                    prefix="threatlog-"
                ) as temporary_directory:

                    file_path = (
                        Path(temporary_directory)
                        / validated.filename
                    )

                    uploaded.stream.seek(0)

                    uploaded.save(file_path)

                    # Verify the saved file size.

                    if (
                        file_path.stat().st_size
                        != validated.size_bytes
                    ):

                        return reject(
                            "Uploaded file size mismatch.",
                            "FILE_SIZE_MISMATCH",
                        )

                    record_event(
                        "SCAN_STARTED",
                        outcome="UNKNOWN",
                        message="Validated security log scan started.",
                        metadata={
                            "request_id": request_id,
                        },
                    )

                    # ----------------------------------------
                    # Threat detection engine
                    # ----------------------------------------

                    scanner = ThreatScanner(
                        offline=True,
                        save_database=True,
                        db_path=database_path,
                        cache_path=cache_path,
                    )

                    result = scanner.scan(
                        file_path
                    )

                    # ----------------------------------------
                    # Security report generation
                    # ----------------------------------------

                    generator = ReportGenerator(
                        report_dir
                    )

                    generated_reports = (
                        generator.generate(
                            result,
                            "all",
                        )
                    )

                    result["downloads"] = [

                        {
                            "name": report.name,

                            "format": report.suffix[1:],

                            "url": (
                                f"/api/reports/{report.name}"
                            ),
                        }

                        for report in generated_reports
                    ]

                    # ----------------------------------------
                    # Successful scan audit
                    # ----------------------------------------

                    record_event(
                        "SCAN_COMPLETED",
                        outcome="SUCCESS",
                        message="Security log scan completed.",
                        metadata={
                            "request_id": request_id,

                            "scan_id": result[
                                "metadata"
                            ]["scan_id"],

                            "total_logs": result[
                                "statistics"
                            ]["total_logs"],

                            "incident_count": result[
                                "statistics"
                            ]["total_incidents"],

                            "status_code": 200,
                        },
                    )

                    return jsonify(result)

            except HTTPException:

                raise

            except Exception:

                app.logger.exception(
                    "Security log scan failed."
                )

                return reject(
                    "Unable to process security log.",
                    "PROCESSING_ERROR",
                    500,
                )

    # ========================================================
    # SECURE REPORT DOWNLOADS
    # ========================================================

    @app.get("/api/reports/<filename>")
    @require_permission("reports:download")
    @limiter.limit(REPORT_LIMIT)
    def download_report(filename):
        """Download an authorized generated report."""

        report_path = Path(filename)

        extension = report_path.suffix.lower()

        # ----------------------------------------------------
        # Validate report filename
        # ----------------------------------------------------

        if (
            "/" in filename
            or "\\" in filename
            or report_path.name != filename
            or extension not in REPORT_EXTENSIONS
            or not filename.startswith("threat_report_")
        ):

            abort(404)

        scan_id = report_path.stem.removeprefix(
            "threat_report_"
        )

        # ----------------------------------------------------
        # Validate report UUID
        # ----------------------------------------------------

        try:

            parsed_id = UUID(scan_id)

        except (ValueError, TypeError):

            abort(404)

        if str(parsed_id) != scan_id:

            abort(404)

        # ----------------------------------------------------
        # Serve report as an attachment
        # ----------------------------------------------------

        response = send_from_directory(
            report_dir,
            filename,
            as_attachment=True,
        )

        # ----------------------------------------------------
        # Audit successful download responses
        # ----------------------------------------------------

        if (
            request.method == "GET"
            and response.status_code in (200, 206)
        ):

            record_event(
                "REPORT_DOWNLOADED",
                outcome="SUCCESS",
                message="Report download response issued.",
                metadata={
                    "scan_id": scan_id,

                    "report_format": extension[1:],

                    "status_code": response.status_code,
                },
            )

        return response

    # ========================================================
    # HTTP ERROR HANDLERS
    # ========================================================

    @app.errorhandler(400)
    def bad_request(error):

        if request.path.startswith("/api/"):

            return jsonify(
                {
                    "error": "Invalid request.",
                    "code": "BAD_REQUEST",
                }
            ), 400

        return error

    @app.errorhandler(403)
    def forbidden(error):

        if request.path.startswith("/api/"):

            return jsonify(
                {
                    "error": "Access forbidden.",
                    "code": "ACCESS_DENIED",
                }
            ), 403

        return error

    @app.errorhandler(404)
    def not_found(error):

        if request.path.startswith("/api/"):

            return jsonify(
                {
                    "error": "Resource not found.",
                    "code": "NOT_FOUND",
                }
            ), 404

        return error

    @app.errorhandler(405)
    def method_not_allowed(error):

        if request.path.startswith("/api/"):

            response = error.get_response()

            response.set_data(
                app.json.dumps(
                    {
                        "error": "Method not allowed.",
                        "code": "METHOD_NOT_ALLOWED",
                    }
                )
            )

            response.content_type = "application/json"

            return response

        return error

    # ========================================================
    # REQUEST SIZE LIMIT
    # ========================================================

    @app.errorhandler(413)
    def request_too_large(error):

        if request.path == "/api/scan":

            record_event(
                "SCAN_FAILED",
                outcome="FAILURE",
                message="Upload request exceeded resource limits.",
                metadata={
                    "reason_code": "FILE_TOO_LARGE",
                    "status_code": 413,
                },
            )

        return jsonify(
            {
                "error": (
                    "Upload exceeds the allowed request "
                    "size or multipart resource limits. "
                    "Maximum log file size is 5 MiB."
                ),
                "code": "FILE_TOO_LARGE",
            }
        ), 413

    # ========================================================
    # RATE LIMIT PROTECTION
    # ========================================================

    @app.errorhandler(429)
    def rate_limit_exceeded(error):

        record_event(
            "RATE_LIMIT_EXCEEDED",
            outcome="DENIED",
            message="Request rate limit exceeded.",
            metadata={
                "reason_code": "RATE_LIMIT_EXCEEDED",
                "status_code": 429,
            },
        )

        response = error.get_response()

        if request.path.startswith("/api/"):

            response.set_data(
                app.json.dumps(
                    {
                        "error": (
                            "Too many requests. "
                            "Try again later."
                        ),

                        "code": "RATE_LIMIT_EXCEEDED",
                    }
                )
            )

            response.content_type = "application/json"

        else:

            response.set_data(
                "Too many requests. "
                "Please wait before trying again."
            )

            response.content_type = "text/plain"

        return response

    # ========================================================
    # INTERNAL SERVER ERRORS
    # ========================================================

    @app.errorhandler(500)
    def internal_server_error(error):

        record_event(
            "SYSTEM_ERROR",
            outcome="FAILURE",
            message="Internal application error.",
            metadata={
                "reason_code": "INTERNAL_SERVER_ERROR",
                "status_code": 500,
            },
        )

        if request.path.startswith("/api/"):

            return jsonify(
                {
                    "error": "Internal server error.",
                    "code": "INTERNAL_SERVER_ERROR",
                }
            ), 500

        return (
            "An internal application error occurred.",
            500,
        )

    return app


# ============================================================
# LOCAL DEVELOPMENT ENTRY POINT
# ============================================================

if __name__ == "__main__":

    application = create_app()

    application.run(
        host="127.0.0.1",
        port=5000,
        debug=False,
    )
