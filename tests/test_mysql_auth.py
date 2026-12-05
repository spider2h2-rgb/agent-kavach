"""Tests for MySQL env configuration, .env loading, check_mysql command, and KavachUserBackend auth."""

from __future__ import annotations

import hashlib
import io
import logging
import os
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from django.contrib import admin
from django.contrib.auth import authenticate, get_user_model
from django.contrib.auth.hashers import make_password
from django.core.management import call_command
from django.core.management.base import CommandError
from django.db import DatabaseError, connection
from django.test import Client

from console.models import KavachUser
from guardsite.settings import _load_dotenv


@pytest.fixture
def kavach_user_table() -> Iterator[None]:
    """Create a temporary SQL table matching MySQL `agent-kavach.user` and drop it after the test."""
    with connection.cursor() as cursor:
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS user (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username VARCHAR(150) NOT NULL UNIQUE,
                email VARCHAR(254) NULL,
                pass VARCHAR(255) NOT NULL
            )
            """
        )
    try:
        yield
    finally:
        with connection.cursor() as cursor:
            cursor.execute("DROP TABLE IF EXISTS user")


def test_load_dotenv_parses_quotes_and_preserves_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        "\n"
        "# comment line\n"
        "TEST_KAVACH_DB=\"agent-kavach\"\n"
        "TEST_KAVACH_USER='alice'\n"
        "TEST_KAVACH_OVERRIDE=from_dotenv\n"
        "INVALID_LINE_NO_EQUALS\n",
        encoding="utf-8",
    )
    monkeypatch.delenv("TEST_KAVACH_DB", raising=False)
    monkeypatch.delenv("TEST_KAVACH_USER", raising=False)
    monkeypatch.setenv("TEST_KAVACH_OVERRIDE", "from_real_env")

    _load_dotenv(env_file)

    assert os.environ["TEST_KAVACH_DB"] == "agent-kavach"
    assert os.environ["TEST_KAVACH_USER"] == "alice"
    assert os.environ["TEST_KAVACH_OVERRIDE"] == "from_real_env"


def test_mysql_settings_config_and_invalid_engine_subprocess() -> None:
    base_env = os.environ.copy()
    for key in ("DJANGO_DEBUG", "DJANGO_SECRET_KEY", "DJANGO_SETTINGS_MODULE", "AGENTGUARD_DB_ENGINE"):
        base_env.pop(key, None)
    base_env["AGENTGUARD_LOAD_DOTENV"] = "false"

    mysql_env = {
        **base_env,
        "DJANGO_DEBUG": "true",
        "AGENTGUARD_DB_ENGINE": "mysql",
        "MYSQL_DATABASE": "agent-kavach",
        "MYSQL_USER": "root",
        "MYSQL_HOST": "127.0.0.1",
        "MYSQL_PORT": "3306",
    }
    code = (
        "import guardsite.settings as s\n"
        "import MySQLdb\n"
        "d = s.DATABASES['default']\n"
        "print('MYSQL_OK', d['ENGINE'], d['NAME'], d['USER'], d['HOST'], d['PORT'], "
        "d['OPTIONS']['charset'], s.AUTHENTICATION_BACKENDS[0], MySQLdb.version_info >= (2, 2, 1))\n"
    )
    res_ok = subprocess.run([sys.executable, "-c", code], env=mysql_env, capture_output=True, text=True)
    assert res_ok.returncode == 0, res_ok.stderr
    assert (
        "MYSQL_OK django.db.backends.mysql agent-kavach root 127.0.0.1 3306 utf8mb4 "
        "console.auth_backend.KavachUserBackend True"
    ) in res_ok.stdout

    bad_env = {**base_env, "DJANGO_DEBUG": "true", "AGENTGUARD_DB_ENGINE": "postgres"}
    res_bad = subprocess.run(
        [sys.executable, "-c", "import guardsite.settings"],
        env=bad_env,
        capture_output=True,
        text=True,
    )
    assert res_bad.returncode != 0
    assert "ImproperlyConfigured" in res_bad.stderr


@pytest.mark.django_db
def test_kavach_auth_pbkdf2_email_sha256_and_login_flow(
    kavach_user_table: None,
    client: Client,
    settings,
) -> None:
    settings.AGENTGUARD_RATE_LIMIT_ENABLED = False
    pbkdf2_hash = make_password("StrongPass!123")
    sha256_hash = hashlib.sha256(b"ShaSecret!456").hexdigest()

    u1 = KavachUser.objects.create(username="ravi", email="Ravi@Example.com", password_value=pbkdf2_hash)
    KavachUser.objects.create(username="meera", email="meera@example.com", password_value=sha256_hash)

    assert "StrongPass!123" not in str(u1)

    # 1. Authenticate and log in via HTTP POST using username + PBKDF2 password
    resp = client.post(
        "/accounts/login/",
        {"username": "ravi", "password": "StrongPass!123"},
    )
    assert resp.status_code == 302
    assert resp.url == "/"

    dash = client.get("/")
    assert dash.status_code == 200

    shadow_user = get_user_model().objects.get(username="ravi")
    assert shadow_user.has_usable_password() is False
    assert shadow_user.email == "Ravi@Example.com"

    # 2. Authenticate via case-insensitive email and SHA-256 hex digest
    meera_auth = authenticate(username="MEERA@EXAMPLE.COM", password="ShaSecret!456")
    assert meera_auth is not None
    assert meera_auth.username == "meera"

    # 3. Wrong password fails
    assert authenticate(username="ravi", password="wrong-password") is None

    # 4. Inactive shadow user is denied
    shadow_user.is_active = False
    shadow_user.save(update_fields=["is_active"])
    assert authenticate(username="ravi", password="StrongPass!123") is None


@pytest.mark.django_db
def test_kavach_legacy_plaintext_flags_and_upgrade(
    kavach_user_table: None,
    settings,
    caplog: pytest.LogCaptureFixture,
) -> None:
    secret_pw = "legacy-plain-9876"
    KavachUser.objects.create(username="legacy_u", email="legacy@example.com", password_value=secret_pw)

    settings.AGENTGUARD_ALLOW_LEGACY_PLAINTEXT_PASS = False
    assert authenticate(username="legacy_u", password=secret_pw) is None

    settings.AGENTGUARD_ALLOW_LEGACY_PLAINTEXT_PASS = True
    settings.AGENTGUARD_UPGRADE_LEGACY_PASSWORDS = True
    with caplog.at_level(logging.WARNING, logger="agentguard.console"):
        auth_user = authenticate(username="legacy_u", password=secret_pw)

    assert auth_user is not None
    assert auth_user.username == "legacy_u"
    assert any("legacy_u" in rec.message for rec in caplog.records)
    assert all(secret_pw not in rec.message for rec in caplog.records)

    refreshed = KavachUser.objects.get(username="legacy_u")
    assert refreshed.password_value.startswith("pbkdf2_sha256$")
    assert authenticate(username="legacy_u", password=secret_pw) is not None


@pytest.mark.django_db
def test_missing_user_table_falls_back_cleanly_to_model_backend(django_user_model) -> None:
    django_user_model.objects.create_user(username="localadmin", password="LocalPassword!1")
    user = authenticate(username="localadmin", password="LocalPassword!1")
    assert user is not None
    assert user.username == "localadmin"
    assert authenticate(username="unknown_user", password="any") is None


def test_kavach_user_admin_excludes_password_field() -> None:
    admin_obj = admin.site._registry[KavachUser]
    assert "password_value" in (admin_obj.exclude or ())
    assert "password_value" not in admin_obj.list_display


@pytest.mark.django_db
def test_check_mysql_command_without_and_with_user_table() -> None:
    out_missing = io.StringIO()
    call_command("check_mysql", stdout=out_missing)
    text_missing = out_missing.getvalue()
    assert "Database connection OK." in text_missing
    assert "Table `user` was not found" in text_missing

    with connection.cursor() as cursor:
        cursor.execute(
            "CREATE TABLE IF NOT EXISTS user ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "username VARCHAR(150) NOT NULL UNIQUE, "
            "email VARCHAR(254), "
            "pass VARCHAR(255) NOT NULL)"
        )
    try:
        KavachUser.objects.create(
            username="audit_u",
            email="audit@example.com",
            password_value="never-print-this-secret",
        )
        out_present = io.StringIO()
        call_command("check_mysql", stdout=out_present)
        text_present = out_present.getvalue()
        assert "Table `user` columns: id, username, email, pass" in text_present
        assert "Kavach `user` rows: 1" in text_present
        assert "never-print-this-secret" not in text_present
    finally:
        with connection.cursor() as cursor:
            cursor.execute("DROP TABLE IF EXISTS user")


def test_check_mysql_command_connection_error(monkeypatch: pytest.MonkeyPatch) -> None:
    failing_cursor = MagicMock()
    failing_cursor.__enter__.return_value = failing_cursor
    failing_cursor.execute.side_effect = DatabaseError("Can't connect to MySQL server")
    monkeypatch.setattr(connection, "cursor", lambda: failing_cursor)

    with pytest.raises(CommandError, match="Database connection failed"):
        call_command("check_mysql")
