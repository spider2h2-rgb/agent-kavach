"""Shared pytest fixtures for AgentGuard."""

from __future__ import annotations

import pytest

from console.ratelimit import rate_limiter


@pytest.fixture(autouse=True)
def _reset_rate_limiter() -> None:
    rate_limiter.reset()
