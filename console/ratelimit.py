"""Lightweight in-memory sliding-window IP rate limiter for Django endpoints."""

from __future__ import annotations

import math
import threading
import time

from django.http import HttpRequest


def get_client_ip(request: HttpRequest) -> str:
    """Extract client IP using REMOTE_ADDR (or X-Forwarded-For first hop if present)."""
    forwarded = request.META.get("HTTP_X_FORWARDED_FOR", "")
    if forwarded:
        first = forwarded.split(",")[0].strip()
        if first:
            return first
    return str(request.META.get("REMOTE_ADDR") or "unknown")


class IPRateLimiter:
    """Thread-safe sliding-window rate limiter keyed by (bucket, client_ip)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[tuple[str, str], list[float]] = {}

    def allow(
        self,
        bucket: str,
        client_ip: str,
        max_requests: int,
        window_seconds: int,
    ) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds)."""
        if max_requests <= 0 or window_seconds <= 0:
            return True, 0
        now = time.monotonic()
        cutoff = now - window_seconds
        key = (bucket, client_ip)
        with self._lock:
            timestamps = [ts for ts in self._buckets.get(key, []) if ts > cutoff]
            if len(timestamps) >= max_requests:
                oldest = timestamps[0]
                retry_after = max(1, int(math.ceil(window_seconds - (now - oldest))))
                self._buckets[key] = timestamps
                return False, retry_after
            timestamps.append(now)
            self._buckets[key] = timestamps
            return True, 0

    def reset(self) -> None:
        """Clear all rate-limit counters (intended for tests)."""
        with self._lock:
            self._buckets.clear()


rate_limiter = IPRateLimiter()
