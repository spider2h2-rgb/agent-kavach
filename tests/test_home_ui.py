"""Tests for public Home page (/home/), header Login icon, Login/Register flow, and footer."""

from __future__ import annotations

import pytest
from django.contrib.auth import get_user_model
from django.db import connection
from django.test import Client

from console.models import KavachUser


@pytest.mark.django_db
def test_public_home_page_header_login_icon_and_footer(client: Client) -> None:
    # Anonymous visitor sees /home/, header login icon link, and footer register/sign-in links
    anon = client.get("/home/")
    assert anon.status_code == 200
    body_anon = anon.content.decode("utf-8")
    assert "Agent Kavach" in body_anon
    assert 'aria-label="Sign In or Register"' in body_anon
    assert 'href="/accounts/login/"' in body_anon
    assert 'href="/accounts/register/"' in body_anon
    assert "<svg" in body_anon
    assert "Live Defense Shield Preview" in body_anon
    assert "Console Navigation" in body_anon
    assert "Security Architecture" in body_anon
    assert "How Agent Kavach Protects Every Request" in body_anon

    # Login page has Sign In / Register tabs and Back to Home link
    login_page = client.get("/accounts/login/")
    assert login_page.status_code == 200
    login_html = login_page.content.decode("utf-8")
    assert "/home/" in login_html
    assert "/accounts/register/" in login_html
    assert "Account Access" in login_html

    # Authenticated user sees Open Dashboard / Launch Autonomous Agent CTAs and account chip
    user = get_user_model().objects.create_user(username="ui_reviewer", password="Password!123")
    client.force_login(user)

    authed = client.get("/home/")
    assert authed.status_code == 200
    body_authed = authed.content.decode("utf-8")
    assert "Open Dashboard" in body_authed
    assert "Launch Autonomous Agent" in body_authed
    assert "ui_reviewer" in body_authed
    assert "Agent Kavach v0.2.0" in body_authed


@pytest.mark.django_db
def test_register_flow_validation_kavach_sync_and_rate_limit(client: Client, settings) -> None:
    settings.AGENTGUARD_RATE_LIMIT_ENABLED = False

    get_reg = client.get("/accounts/register/")
    assert get_reg.status_code == 200
    assert "Create Console Account" in get_reg.content.decode("utf-8")

    # Validation error (short/mismatched password) never echoes submitted secrets
    bad_post = client.post(
        "/accounts/register/",
        {
            "username": "new_secops",
            "email": "secops@example.com",
            "password": "short",
            "confirm_password": "other",
        },
    )
    assert bad_post.status_code == 200
    bad_html = bad_post.content.decode("utf-8")
    assert "at least 8 characters" in bad_html
    assert "do not match" in bad_html
    assert "short" not in bad_html

    # Create temporary MySQL-compatible `user` table and verify registration syncs hashed password
    with connection.cursor() as cursor:
        cursor.execute(
            "CREATE TABLE IF NOT EXISTS user ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "username VARCHAR(150) NOT NULL UNIQUE, "
            "email VARCHAR(254), "
            "pass VARCHAR(255) NOT NULL)"
        )
    try:
        ok_post = client.post(
            "/accounts/register/",
            {
                "username": "kavach_op",
                "email": "op@example.com",
                "password": "StrongPassword!99",
                "confirm_password": "StrongPassword!99",
            },
        )
        assert ok_post.status_code == 302
        assert ok_post.url == "/"

        created_user = get_user_model().objects.get(username="kavach_op")
        assert created_user.is_staff is False
        assert created_user.is_superuser is False
        assert created_user.check_password("StrongPassword!99")

        synced = KavachUser.objects.get(username="kavach_op")
        assert synced.email == "op@example.com"
        assert synced.password_value.startswith("pbkdf2_sha256$")
        assert "StrongPassword!99" not in synced.password_value

        # Duplicate username rejected when logged out
        client.logout()
        dup_post = client.post(
            "/accounts/register/",
            {
                "username": "kavach_op",
                "email": "other@example.com",
                "password": "StrongPassword!99",
                "confirm_password": "StrongPassword!99",
            },
        )
        assert dup_post.status_code == 200
        assert "already taken" in dup_post.content.decode("utf-8")
    finally:
        with connection.cursor() as cursor:
            cursor.execute("DROP TABLE IF EXISTS user")

    # Rate limit enforcement on /accounts/register/
    settings.AGENTGUARD_RATE_LIMIT_ENABLED = True
    settings.AGENTGUARD_LOGIN_RATE_LIMIT = (1, 300)
    r1 = client.post("/accounts/register/", {"username": "rl_user1", "email": "bad", "password": "1", "confirm_password": "2"})
    assert r1.status_code == 200
    r2 = client.post("/accounts/register/", {"username": "rl_user2", "email": "bad", "password": "1", "confirm_password": "2"})
    assert r2.status_code == 429
    assert "Retry-After" in r2
