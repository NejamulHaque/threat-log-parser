"""Secure user authentication and account management."""

import re
import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

from argon2 import PasswordHasher
from argon2.exceptions import (
    InvalidHashError,
    VerificationError,
    VerifyMismatchError,
)
from argon2.low_level import Type
from flask_login import UserMixin

PASSWORD_HASHER = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=2,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)

VALID_ROLES = frozenset({"admin", "analyst", "viewer"})

USERNAME_PATTERN = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")


class User(UserMixin):
    """Authenticated ThreatLog user."""

    def __init__(self, user_id, username, role, active=True):
        self.id = user_id
        self.username = username
        self.role = role
        self.active = bool(active)

    @property
    def is_active(self):
        return self.active


class AuthenticationManager:
    """Manage user accounts and verify credentials."""

    def __init__(self, db_path=None):
        root = Path(__file__).resolve().parents[2]

        self.db_path = Path(db_path or root / "data" / "threatlog.db")

        self.db_path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        self.initialize()

        # Reduce timing differences for unknown usernames.
        self.dummy_hash = PASSWORD_HASHER.hash("unused-dummy-password")

    def connect(self):
        connection = sqlite3.connect(
            self.db_path,
            timeout=10,
        )

        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")

        return connection

    def initialize(self):
        """Create the users table if it does not exist."""

        with closing(self.connect()) as connection, connection:
            connection.execute(
                """
                    CREATE TABLE IF NOT EXISTS users (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        username TEXT NOT NULL UNIQUE,
                        password_hash TEXT NOT NULL,
                        role TEXT NOT NULL CHECK (
                            role IN ('admin', 'analyst', 'viewer')
                        ),
                        active INTEGER NOT NULL DEFAULT 1,
                        created_at TEXT NOT NULL,
                        last_login TEXT
                    )
                    """
            )

    @staticmethod
    def validate_username(username):
        """Validate and normalize a username."""

        if not isinstance(username, str):
            raise ValueError("Invalid username.")

        username = username.strip().lower()

        if not USERNAME_PATTERN.fullmatch(username):
            raise ValueError(
                "Username must contain 3-32 letters, "
                "numbers, dots, underscores or hyphens."
            )

        return username

    @staticmethod
    def validate_password(password):
        """Enforce password length requirements."""

        if not isinstance(password, str):
            raise ValueError("Invalid password.")

        if not 15 <= len(password) <= 128:
            raise ValueError("Password must contain 15-128 characters.")

    @staticmethod
    def hash_password(password):
        """Hash a password using Argon2id."""

        return PASSWORD_HASHER.hash(password)

    @staticmethod
    def verify_password(password_hash, password):
        """Safely verify a password."""

        try:
            return PASSWORD_HASHER.verify(
                password_hash,
                password,
            )

        except (
            VerifyMismatchError,
            VerificationError,
            InvalidHashError,
        ):
            return False

    @staticmethod
    def row_to_user(row):
        if row is None:
            return None

        return User(
            user_id=row["id"],
            username=row["username"],
            role=row["role"],
            active=row["active"],
        )

    def create_user(
        self,
        username,
        password,
        role="viewer",
    ):
        """Create a user with a securely hashed password."""

        username = self.validate_username(username)
        self.validate_password(password)

        if role not in VALID_ROLES:
            raise ValueError("Invalid user role.")

        password_hash = self.hash_password(password)

        created_at = datetime.now(UTC).isoformat()

        try:
            with closing(self.connect()) as connection, connection:
                cursor = connection.execute(
                    """
                        INSERT INTO users (
                            username,
                            password_hash,
                            role,
                            created_at
                        )
                        VALUES (?, ?, ?, ?)
                        """,
                    (
                        username,
                        password_hash,
                        role,
                        created_at,
                    ),
                )

                user_id = cursor.lastrowid

        except sqlite3.IntegrityError as error:
            raise ValueError(
                "Unable to create user. Username may already exist."
            ) from error

        return self.get_user(user_id)

    def get_user(self, user_id):
        """Retrieve a user by ID."""

        with closing(self.connect()) as connection:
            row = connection.execute(
                """
                SELECT id, username, role, active
                FROM users
                WHERE id = ?
                """,
                (user_id,),
            ).fetchone()

        return self.row_to_user(row)

    def authenticate(self, username, password):
        """Authenticate a user without exposing account status."""

        if not isinstance(password, str):
            return None

        if len(password) > 128:
            return None

        try:
            username = self.validate_username(username)
        except ValueError:
            return None

        with closing(self.connect()) as connection:
            row = connection.execute(
                """
                SELECT *
                FROM users
                WHERE username = ?
                """,
                (username,),
            ).fetchone()

            password_hash = row["password_hash"] if row is not None else self.dummy_hash

            verified = self.verify_password(
                password_hash,
                password,
            )

            if not verified or row is None or not row["active"]:
                return None

            with connection:
                connection.execute(
                    """
                    UPDATE users
                    SET last_login = ?
                    WHERE id = ?
                    """,
                    (
                        datetime.now(UTC).isoformat(),
                        row["id"],
                    ),
                )

                if PASSWORD_HASHER.check_needs_rehash(password_hash):
                    connection.execute(
                        """
                        UPDATE users
                        SET password_hash = ?
                        WHERE id = ?
                        """,
                        (
                            self.hash_password(password),
                            row["id"],
                        ),
                    )

        return self.row_to_user(row)
