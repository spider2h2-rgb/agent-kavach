"""Sensitive-data detection and redaction utilities.

Returns only category types and counts (never raw secret values) during detection,
and replaces matched spans with deterministic [REDACTED:<TYPE>] placeholders.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Any

_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]*?(?:-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|$)"
)
_AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_BEARER_RE = re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]{12,}=*", re.IGNORECASE)
_KV_SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|api_secret|client_secret|access_token|refresh_token|auth_token)\b"
    r"(\s*[=:]\s*)"
    r"(\"[^\n\"]+\"|'[^\n']+'|[^\s,;\"'`]+)"
)
_KNOWN_API_KEY_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{12,}|AIza[0-9A-Za-z_-]{20,})\b"
)
_LABELED_API_KEY_RE = re.compile(
    r"(?i)\b(api[_-]?key|x-api-key)\b(\s*[=:]\s*)(\"[^\n\"]+\"|'[^\n']+'|[A-Za-z0-9_\-./+=]{8,})"
)
_HIGH_ENTROPY_CANDIDATE_RE = re.compile(r"\b[A-Za-z0-9_\-+=]{24,}\b")
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_CC_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
_AADHAAR_RE = re.compile(r"(?<![\d+\-])[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}(?![\s-]?\d)")
_PAN_RE = re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b")
_PHONE_IN_INTL_RE = re.compile(
    r"(?<!\w)(?:\+91[\s-]?[6-9]\d{4}[\s-]?\d{5}|\+91[\s-]?[6-9]\d{9}|(?<!\d)[6-9]\d{9}(?!\d)|"
    r"\+[1-9]\d{0,2}[\s-]?\(?\d{2,4}\)?[\s-]?\d{3,4}[\s-]?\d{4})(?!\w)"
)

_SENSITIVE_DICT_PASSWORD_KEYS = {
    "password",
    "passwd",
    "pwd",
    "secret",
    "client_secret",
    "api_secret",
}
_SENSITIVE_DICT_API_KEYS = {
    "api_key",
    "apikey",
    "x-api-key",
    "token",
    "access_token",
    "refresh_token",
    "auth_token",
    "bearer",
}


@dataclass(frozen=True)
class _Span:
    start: int
    end: int
    kind: str
    replacement: str


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_high_entropy_token(token: str) -> bool:
    if len(token) < 24 or _UUID_RE.match(token):
        return False
    classes = sum(
        [
            any(c.islower() for c in token),
            any(c.isupper() for c in token),
            any(c.isdigit() for c in token),
            any(c in "_-+=" for c in token),
        ]
    )
    if classes < 3:
        return False
    return _shannon_entropy(token) >= 4.0


def luhn_valid(digits: str) -> bool:
    """Validate a numeric string with the Luhn checksum algorithm."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    if len(set(digits)) == 1:
        return False
    total = 0
    reverse = digits[::-1]
    for idx, ch in enumerate(reverse):
        num = int(ch)
        if idx % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0


def _overlaps(start: int, end: int, existing: list[_Span]) -> bool:
    return any(not (end <= s.start or start >= s.end) for s in existing)


def _find_spans(text: str) -> list[_Span]:
    spans: list[_Span] = []

    def add(start: int, end: int, kind: str, replacement: str) -> None:
        if not _overlaps(start, end, spans):
            spans.append(_Span(start=start, end=end, kind=kind, replacement=replacement))

    for m in _PRIVATE_KEY_RE.finditer(text):
        add(m.start(), m.end(), "private_key", "[REDACTED:PRIVATE_KEY]")

    for m in _AWS_KEY_RE.finditer(text):
        add(m.start(), m.end(), "aws_key", "[REDACTED:AWS_KEY]")

    for m in _BEARER_RE.finditer(text):
        add(m.start(), m.end(), "bearer_token", "Bearer [REDACTED:BEARER_TOKEN]")

    for m in _KV_SECRET_RE.finditer(text):
        key, sep = m.group(1), m.group(2)
        add(m.start(), m.end(), "password", f"{key}{sep}[REDACTED:PASSWORD]")

    for m in _LABELED_API_KEY_RE.finditer(text):
        key, sep = m.group(1), m.group(2)
        add(m.start(), m.end(), "api_key", f"{key}{sep}[REDACTED:API_KEY]")

    for m in _KNOWN_API_KEY_RE.finditer(text):
        add(m.start(), m.end(), "api_key", "[REDACTED:API_KEY]")

    for m in _HIGH_ENTROPY_CANDIDATE_RE.finditer(text):
        if _is_high_entropy_token(m.group(0)):
            add(m.start(), m.end(), "api_key", "[REDACTED:API_KEY]")

    for m in _EMAIL_RE.finditer(text):
        add(m.start(), m.end(), "email", "[REDACTED:EMAIL]")

    for m in _CC_CANDIDATE_RE.finditer(text):
        digits = re.sub(r"[ -]", "", m.group(0))
        if luhn_valid(digits):
            add(m.start(), m.end(), "credit_card", "[REDACTED:CREDIT_CARD]")

    for m in _AADHAAR_RE.finditer(text):
        # Skip if immediately preceded by `<digit><space/dash>` unless that digit is already part of a matched span (e.g. a CC).
        if (
            m.start() >= 2
            and text[m.start() - 1] in " -"
            and text[m.start() - 2].isdigit()
            and not any(s.start <= m.start() - 2 < s.end for s in spans)
        ):
            continue
        add(m.start(), m.end(), "aadhaar", "[REDACTED:AADHAAR]")

    for m in _PAN_RE.finditer(text):
        add(m.start(), m.end(), "pan", "[REDACTED:PAN]")

    for m in _PHONE_IN_INTL_RE.finditer(text):
        add(m.start(), m.end(), "phone", "[REDACTED:PHONE]")

    spans.sort(key=lambda s: s.start)
    return spans


def redact_text(text: str) -> str:
    """Replace all detected sensitive spans in text with [REDACTED:<TYPE>] tags."""
    if not text:
        return text
    spans = _find_spans(text)
    if not spans:
        return text
    out: list[str] = []
    cursor = 0
    for span in spans:
        out.append(text[cursor:span.start])
        out.append(span.replacement)
        cursor = span.end
    out.append(text[cursor:])
    return "".join(out)


def _walk_detect(data: Any, counts: dict[str, int]) -> None:
    if isinstance(data, str):
        for span in _find_spans(data):
            counts[span.kind] = counts.get(span.kind, 0) + 1
    elif isinstance(data, dict):
        for key, value in data.items():
            key_lower = str(key).strip().lower()
            if isinstance(value, str) and value.strip() and not value.startswith("[REDACTED:"):
                if key_lower in _SENSITIVE_DICT_PASSWORD_KEYS:
                    counts["password"] = counts.get("password", 0) + 1
                    continue
                if key_lower in _SENSITIVE_DICT_API_KEYS:
                    counts["api_key"] = counts.get("api_key", 0) + 1
                    continue
            _walk_detect(value, counts)
    elif isinstance(data, (list, tuple, set)):
        for item in data:
            _walk_detect(item, counts)


def detect_sensitive(data: Any) -> dict[str, int]:
    """Detect sensitive data types in text or nested structures.

    Returns only {type_name: count} and never exposes raw matched values.
    """
    counts: dict[str, int] = {}
    _walk_detect(data, counts)
    return counts


def redact_structure(data: Any) -> Any:
    """Recursively redact sensitive data inside strings, dicts, and lists."""
    if isinstance(data, str):
        return redact_text(data)
    if isinstance(data, dict):
        redacted_dict: dict[Any, Any] = {}
        for key, value in data.items():
            key_lower = str(key).strip().lower()
            if isinstance(value, str) and value.strip():
                if key_lower in _SENSITIVE_DICT_PASSWORD_KEYS:
                    redacted_dict[key] = "[REDACTED:PASSWORD]"
                    continue
                if key_lower in _SENSITIVE_DICT_API_KEYS:
                    redacted_dict[key] = "[REDACTED:API_KEY]"
                    continue
            redacted_dict[key] = redact_structure(value)
        return redacted_dict
    if isinstance(data, list):
        return [redact_structure(item) for item in data]
    if isinstance(data, tuple):
        return tuple(redact_structure(item) for item in data)
    return data
