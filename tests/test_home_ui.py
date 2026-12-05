"""Tests for public Home page (/home/), upgraded Header/Footer, and Login/Dashboard links."""

from __future__ import annotations

import pytest
from django.contrib.auth import get_user_model
from django.test import Client


@pytest.mark.django_db
def test_public_home_page_header_footer_and_auth_states(client: Client) -> None:
    # Anonymous visitor can access /home/ without login
    anon = client.get("/home/")
    assert anon.status_code == 200
    body_anon = anon.content.decode("utf-8")
    assert "Agent Kavach" in body_anon
    assert "Sign In to Console" in body_anon
    assert "Console Navigation" in body_anon
    assert "Security Architecture" in body_anon
    assert "How Agent Kavach Protects Every Request" in body_anon

    # Login page includes Back to Home link
    login_page = client.get("/accounts/login/")
    assert login_page.status_code == 200
    assert "/home/" in login_page.content.decode("utf-8")

    # Authenticated user sees Open Dashboard / Launch Autonomous Agent CTAs and full nav
    user = get_user_model().objects.create_user(username="ui_reviewer", password="Password!123")
    client.force_login(user)

    authed = client.get("/home/")
    assert authed.status_code == 200
    body_authed = authed.content.decode("utf-8")
    assert "Open Dashboard" in body_authed
    assert "Launch Autonomous Agent" in body_authed
    assert "ui_reviewer" in body_authed
    assert "Agent Kavach v0.2.0" in body_authed
