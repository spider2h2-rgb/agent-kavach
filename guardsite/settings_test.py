"""Pytest-specific Django settings enabling DEBUG for local HTTP test client execution."""

from __future__ import annotations

import os

os.environ.setdefault("DJANGO_DEBUG", "true")
os.environ.setdefault("DJANGO_SECRET_KEY", "pytest-ephemeral-secret-key-not-for-prod-0123456789")

from guardsite.settings import *  # noqa: E402, F403
