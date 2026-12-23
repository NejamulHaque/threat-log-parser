import os
import secrets
import tempfile
from pathlib import Path
from uuid import UUID

from flask import (
    Flask,
    abort,
    jsonify,
    render_template,
    request,
    send_from_directory,
    session,
)
from werkzeug.utils import secure_filename

from src.database import IncidentDatabase
from src.reporter import ReportGenerator
from src.scanner import ThreatScanner

ROOT = Path(__file__).resolve().parents[1]


def create_app(test_config=None):
    app = Flask(__name__)

    app.config.update(
        SECRET_KEY=os.environ.get("THREATLOG_SECRET") or secrets.token_hex(32),
        MAX_CONTENT_LENGTH=5 * 1024 * 1024,
        DATABASE_PATH=ROOT / "data" / "threatlog.db",
        REPORT_DIR=ROOT / "reports",
        CACHE_PATH=ROOT / "data" / "threat_feed.txt",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
    )

    if test_config:
        app.config.update(test_config)

    database = IncidentDatabase(app.config["DATABASE_PATH"])

    @app.after_request
    def security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"

        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self'; "
            "img-src 'self' data:; "
            "object-src 'none'; "
            "frame-ancestors 'none'; "
            "base-uri 'none'; "
            "form-action 'self'"
        )

        return response

    @app.get("/")
    def index():
        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_hex(32)

        return render_template(
            "index.html",
            csrf_token=session["csrf_token"],
        )

    @app.get("/api/health")
    def health():
        return jsonify(
            {
                "status": "online",
                "version": "2.0.0",
            }
        )

    @app.get("/api/statistics")
    def statistics():
        return jsonify(database.get_statistics())

    @app.get("/api/incidents")
    def incidents():
        limit = request.args.get(
            "limit",
            default=100,
            type=int,
        )

        limit = max(1, min(limit, 1000))

        return jsonify(database.get_incidents(limit))

    @app.post("/api/scan")
    def scan():
        token = request.headers.get("X-CSRF-Token", "")

        expected = session.get("csrf_token", "")

        if not expected or not secrets.compare_digest(token, expected):
            return jsonify({"error": "Invalid security token"}), 403

        uploaded = request.files.get("file")

        if not uploaded or not uploaded.filename:
            return jsonify({"error": "Please select a log file"}), 400

        filename = secure_filename(uploaded.filename)

        allowed = {".log", ".txt", ".json", ".jsonl"}

        if Path(filename).suffix.lower() not in allowed:
            return jsonify({"error": "Unsupported file type"}), 400

        try:
            with tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / filename

                uploaded.save(path)

                scanner = ThreatScanner(
                    offline=True,
                    save_database=True,
                    db_path=app.config["DATABASE_PATH"],
                    cache_path=app.config["CACHE_PATH"],
                )

                report = scanner.scan(path)

                generator = ReportGenerator(app.config["REPORT_DIR"])

                files = generator.generate(report, "all")

                report["downloads"] = [
                    {
                        "name": file.name,
                        "format": file.suffix[1:],
                        "url": f"/api/reports/{file.name}",
                    }
                    for file in files
                ]

                return jsonify(report)

        except Exception:
            app.logger.exception("Log scan failed")

            return jsonify({"error": "Unable to analyze the log file"}), 500

    @app.get("/api/reports/<filename>")
    def download_report(filename):
        path = Path(filename)

        if path.suffix not in {".json", ".csv", ".html"}:
            abort(404)

        prefix = "threat_report_"

        if not path.stem.startswith(prefix):
            abort(404)

        try:
            UUID(path.stem[len(prefix) :])
        except ValueError:
            abort(404)

        return send_from_directory(
            app.config["REPORT_DIR"],
            filename,
            as_attachment=True,
        )

    @app.errorhandler(413)
    def file_too_large(error):
        return jsonify({"error": "Maximum request size is 5 MB"}), 413

    return app


if __name__ == "__main__":
    create_app().run(
        host="127.0.0.1",
        port=5000,
        debug=False,
    )
