"""SQLite-backed server-side session management.

ThreatLog v2.0.0
Author: Nejamul Haque
Portfolio: https://nejamulhaque.vercel.app
"""

import hashlib
import re
import secrets
import sqlite3
import time
from contextlib import closing

from flask.sessions import (
    SessionInterface,
    SessionMixin,
)
from werkzeug.datastructures import CallbackDict

SID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{43}$")


class ServerSession(CallbackDict, SessionMixin):
    def __init__(
        self,
        initial=None,
        sid=None,
        new=True,
    ):

        def on_update(session):
            session.modified = True

        super().__init__(initial, on_update)

        self.sid = sid or secrets.token_urlsafe(32)
        self.new = new
        self.modified = False


class SQLiteSessionInterface(SessionInterface):
    def __init__(
        self,
        db_path,
        idle_timeout=900,
        absolute_timeout=1800,
    ):

        self.db_path = db_path
        self.idle_timeout = idle_timeout
        self.absolute_timeout = absolute_timeout

        self.initialize()

    def connect(self):

        connection = sqlite3.connect(
            self.db_path,
            timeout=10,
        )

        connection.row_factory = sqlite3.Row

        return connection

    @staticmethod
    def hash_sid(sid):

        return hashlib.sha256(sid.encode("ascii")).hexdigest()

    def initialize(self):

        with closing(self.connect()) as connection, connection:
            connection.executescript(
                """
                    CREATE TABLE IF NOT EXISTS web_sessions (
                        sid_hash TEXT PRIMARY KEY,
                        session_data TEXT NOT NULL,
                        created_at INTEGER NOT NULL,
                        last_seen INTEGER NOT NULL
                    );

                    CREATE INDEX IF NOT EXISTS
                        idx_web_sessions_last_seen
                    ON web_sessions(last_seen);
                    """
            )

    def revoke(self, sid):

        with closing(self.connect()) as connection, connection:
            connection.execute(
                """
                    DELETE FROM web_sessions
                    WHERE sid_hash = ?
                    """,
                (self.hash_sid(sid),),
            )

    def rotate(self, session):

        self.revoke(session.sid)

        session.sid = secrets.token_urlsafe(32)
        session.new = True
        session.modified = True

    def cleanup(self):

        now = int(time.time())

        with closing(self.connect()) as connection, connection:
            connection.execute(
                """
                    DELETE FROM web_sessions
                    WHERE last_seen <= ?
                    OR created_at <= ?
                    """,
                (
                    now - self.idle_timeout,
                    now - self.absolute_timeout,
                ),
            )

    def open_session(self, app, request):

        sid = request.cookies.get(self.get_cookie_name(app))

        if not sid or not SID_PATTERN.fullmatch(sid):
            return ServerSession()

        now = int(time.time())

        with closing(self.connect()) as connection:
            row = connection.execute(
                """
                SELECT session_data, created_at, last_seen
                FROM web_sessions
                WHERE sid_hash = ?
                """,
                (self.hash_sid(sid),),
            ).fetchone()

        if row is None:
            return ServerSession()

        expired = (
            now - row["last_seen"] >= self.idle_timeout
            or now - row["created_at"] >= self.absolute_timeout
        )

        if expired:
            self.revoke(sid)

            return ServerSession()

        try:
            data = app.json.loads(row["session_data"])

        except (ValueError, TypeError):
            self.revoke(sid)

            return ServerSession()

        if not isinstance(data, dict):
            self.revoke(sid)

            return ServerSession()

        return ServerSession(
            initial=data,
            sid=sid,
            new=False,
        )

    def save_session(self, app, session, response):

        cookie_name = self.get_cookie_name(app)
        cookie_path = self.get_cookie_path(app)
        cookie_domain = self.get_cookie_domain(app)

        response.vary.add("Cookie")

        if not session:
            if not session.new:
                self.revoke(session.sid)

            if session.modified:
                response.delete_cookie(
                    cookie_name,
                    path=cookie_path,
                    domain=cookie_domain,
                    secure=self.get_cookie_secure(app),
                    httponly=self.get_cookie_httponly(app),
                    samesite=self.get_cookie_samesite(app),
                )

            return

        now = int(time.time())

        self.cleanup()

        sid_hash = self.hash_sid(session.sid)

        payload = app.json.dumps(dict(session))

        with closing(self.connect()) as connection, connection:
            if session.new:
                connection.execute(
                    """
                        INSERT INTO web_sessions (
                            sid_hash,
                            session_data,
                            created_at,
                            last_seen
                        )
                        VALUES (?, ?, ?, ?)
                        """,
                    (
                        sid_hash,
                        payload,
                        now,
                        now,
                    ),
                )

            else:
                if session.modified:
                    cursor = connection.execute(
                        """
                            UPDATE web_sessions
                            SET session_data = ?,
                                last_seen = ?
                            WHERE sid_hash = ?
                            """,
                        (
                            payload,
                            now,
                            sid_hash,
                        ),
                    )

                else:
                    cursor = connection.execute(
                        """
                            UPDATE web_sessions
                            SET last_seen = ?
                            WHERE sid_hash = ?
                            """,
                        (now, sid_hash),
                    )

                if cursor.rowcount == 0:
                    # Never recreate a revoked session.
                    return

        if session.new or session.modified:
            response.set_cookie(
                cookie_name,
                session.sid,
                httponly=self.get_cookie_httponly(app),
                secure=self.get_cookie_secure(app),
                samesite=self.get_cookie_samesite(app),
                domain=cookie_domain,
                path=cookie_path,
            )


def init_sessions(app):

    app.session_interface = SQLiteSessionInterface(
        db_path=app.config["DATABASE_PATH"],
        idle_timeout=app.config.get(
            "SESSION_IDLE_TIMEOUT",
            900,
        ),
        absolute_timeout=app.config.get(
            "SESSION_ABSOLUTE_TIMEOUT",
            1800,
        ),
    )
