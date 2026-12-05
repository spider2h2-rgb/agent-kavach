"""Phase 1 tests: secure production defaults, fail-closed API key, and rate limiting."""

import json
import logging
import os
import subprocess
import sys

import pytest
from django.test import Client


def _import_settings_with_env(extra_env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    for key in ("DJANGO_DEBUG", "DJANGO_SECRET_KEY", "DJANGO_SETTINGS_MODULE", "AGENTGUARD_DB_ENGINE"):
        env.pop(key, None)
    env.setdefault("AGENTGUARD_LOAD_DOTENV", "false")
    env.update(extra_env)
    code = (
        "import guardsite.settings as s\n"
        "print('OK', s.DEBUG, s.SESSION_COOKIE_SECURE, s.CSRF_COOKIE_SECURE, "
        "s.SECURE_HSTS_SECONDS, s.X_FRAME_OPTIONS, s.SECURE_CONTENT_TYPE_NOSNIFF)\n"
    )
    return subprocess.run(
        [sys.executable, "-c", code],
        env=env,
        capture_output=True,
        text=True,
    )


def test_debug_defaults_false_and_requires_strong_secret_key() -> None:
    # Default DJANGO_DEBUG=false without DJANGO_SECRET_KEY -> ImproperlyConfigured
    res_missing = _import_settings_with_env({})
    assert res_missing.returncode != 0
    assert "ImproperlyConfigured" in res_missing.stderr

    # Placeholder secret key -> ImproperlyConfigured
    res_placeholder = _import_settings_with_env(
        {"DJANGO_DEBUG": "false", "DJANGO_SECRET_KEY": "replace-with-a-long-random-secret-key"}
    )
    assert res_placeholder.returncode != 0
    assert "ImproperlyConfigured" in res_placeholder.stderr

    # Valid production secret key -> loads with secure cookies, HSTS, X-Frame-Options=DENY
    res_prod = _import_settings_with_env(
        {"DJANGO_DEBUG": "false", "DJANGO_SECRET_KEY": "prod-real-random-key-998877665544"}
    )
    assert res_prod.returncode == 0, res_prod.stderr
    assert "OK False True True 31536000 DENY True" in res_prod.stdout


@pytest.mark.django_db
def test_empty_api_key_refused_in_prod_and_warns_in_debug(settings, client: Client, caplog) -> None:
    settings.AGENTGUARD_API_KEY = ""
    settings.DEBUG = False

    resp_prod = client.post(
        "/api/scan/input",
        data=json.dumps({"text": "hello"}),
        content_type="application/json",
    )
    assert resp_prod.status_code == 401
    assert "AGENTGUARD_API_KEY" in resp_prod.json()["error"]

    settings.DEBUG = True
    with caplog.at_level(logging.WARNING, logger="agentguard.console"):
        resp_dev = client.post(
            "/api/scan/input",
            data=json.dumps({"text": "hello"}),
            content_type="application/json",
        )
    assert resp_dev.status_code == 200
    assert any("AGENTGUARD_API_KEY is not configured" in rec.message for rec in caplog.records)


@pytest.mark.django_db
def test_rate_limiting_on_api_scan_and_login(settings, client: Client) -> None:
    settings.AGENTGUARD_API_KEY = "rl-key"
    settings.AGENTGUARD_RATE_LIMIT_ENABLED = True
    settings.AGENTGUARD_API_RATE_LIMIT = (2, 60)
    settings.AGENTGUARD_LOGIN_RATE_LIMIT = (2, 300)

    for _ in range(2):
        r = client.post(
            "/api/scan/input",
            data=json.dumps({"text": "hello"}),
            content_type="application/json",
            HTTP_X_API_KEY="rl-key",
        )
        assert r.status_code == 200

    r_limited = client.post(
        "/api/scan/input",
        data=json.dumps({"text": "hello"}),
        content_type="application/json",
        HTTP_X_API_KEY="rl-key",
    )
    assert r_limited.status_code == 429
    assert "Retry-After" in r_limited

    for _ in range(2):
        rl = client.post("/accounts/login/", {"username": "nope", "password": "bad"})
        assert rl.status_code == 200

    rl_limited = client.post("/accounts/login/", {"username": "nope", "password": "bad"})
    assert rl_limited.status_code == 429
    assert "Retry-After" in rl_limited
