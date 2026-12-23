"""Tests for ThreatLog authentication."""

import pytest

from src.security.authentication import AuthenticationManager


@pytest.fixture
def manager(tmp_path):
    return AuthenticationManager(db_path=tmp_path / "test_auth.db")


@pytest.fixture
def password():
    return "synthetic-test-passphrase-123"


def test_create_admin(manager, password):
    user = manager.create_user(
        "testadmin",
        password,
        "admin",
    )

    assert user.username == "testadmin"
    assert user.role == "admin"
    assert user.is_active


def test_default_role(manager, password):
    user = manager.create_user("testviewer", password)

    assert user.role == "viewer"


def test_valid_login(manager, password):
    manager.create_user("testuser", password)

    user = manager.authenticate("testuser", password)

    assert user is not None
    assert user.username == "testuser"


def test_invalid_password(manager, password):
    manager.create_user("testuser", password)

    assert (
        manager.authenticate(
            "testuser",
            "incorrect-password",
        )
        is None
    )


def test_unknown_user(manager, password):
    assert (
        manager.authenticate(
            "unknown",
            password,
        )
        is None
    )


def test_duplicate_username(manager, password):
    manager.create_user("testuser", password)

    with pytest.raises(ValueError):
        manager.create_user("testuser", password)


def test_invalid_role(manager, password):
    with pytest.raises(ValueError):
        manager.create_user(
            "testuser",
            password,
            "superuser",
        )


def test_short_password(manager):
    with pytest.raises(ValueError):
        manager.create_user("testuser", "short")


def test_invalid_username(manager, password):
    with pytest.raises(ValueError):
        manager.create_user(
            "invalid user!",
            password,
        )


def test_argon2id_hash(manager, password):
    hashed = manager.hash_password(password)

    assert hashed != password
    assert hashed.startswith("$argon2id$")
    assert manager.verify_password(hashed, password)


def test_unique_password_salts(manager, password):
    first = manager.hash_password(password)
    second = manager.hash_password(password)

    assert first != second


def test_username_normalization(manager, password):
    user = manager.create_user(" TestUser ", password)

    assert user.username == "testuser"


def test_get_user(manager, password):
    created = manager.create_user("testuser", password)

    retrieved = manager.get_user(created.id)

    assert retrieved.username == created.username


def test_disabled_account(manager, password):
    user = manager.create_user("testuser", password)

    from contextlib import closing

    with closing(manager.connect()) as connection, connection:
        connection.execute(
            "UPDATE users SET active = 0 WHERE id = ?",
            (user.id,),
        )

    assert (
        manager.authenticate(
            "testuser",
            password,
        )
        is None
    )


def test_sql_injection_rejected(manager, password):
    assert (
        manager.authenticate(
            "' OR 1=1 --",
            password,
        )
        is None
    )


def test_password_not_stored_in_plaintext(manager, password):
    manager.create_user("testuser", password)

    from contextlib import closing

    with closing(manager.connect()) as connection:
        row = connection.execute(
            """
            SELECT password_hash
            FROM users
            WHERE username = ?
            """,
            ("testuser",),
        ).fetchone()

    assert row["password_hash"] != password
    assert row["password_hash"].startswith("$argon2id$")
