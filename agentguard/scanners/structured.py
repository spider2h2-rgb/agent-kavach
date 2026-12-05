"""Structured content extraction (JSON strings, HTML attributes, Markdown link/image titles)."""

from __future__ import annotations

import json
import re
from html.parser import HTMLParser
from typing import Any

_JSON_BLOCK_RE = re.compile(r"(?:\{[\s\S]{8,8000}\}|\[[\s\S]{8,8000}\])")
_MD_LINK_TITLE_RE = re.compile(
    r"!?\[([^\]]*)\]\(([^)\s]+)(?:\s+[\"']([^\"']+)[\"'])?\)"
)
_INSPECTED_HTML_ATTRS = frozenset(
    {"alt", "title", "aria-label", "placeholder", "content", "value"}
)


class _AttributeHTMLParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.segments: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        for attr_name, attr_val in attrs:
            if not attr_val or not attr_val.strip():
                continue
            low = attr_name.lower()
            if low in _INSPECTED_HTML_ATTRS or low.startswith("data-"):
                self.segments.append(attr_val.strip())

    def handle_comment(self, data: str) -> None:
        if data and data.strip():
            self.segments.append(f"<!-- {data.strip()} -->")


def _collect_json_strings(obj: Any, out: list[str], depth: int = 0) -> None:
    if depth > 12:
        return
    if isinstance(obj, str):
        cleaned = obj.strip()
        if cleaned:
            out.append(cleaned)
    elif isinstance(obj, dict):
        for val in obj.values():
            _collect_json_strings(val, out, depth + 1)
    elif isinstance(obj, list):
        for item in obj:
            _collect_json_strings(item, out, depth + 1)


def extract_structured_segments(text: str) -> list[str]:
    """Extract hidden/escaped text from JSON, HTML attributes/comments, and Markdown titles."""
    segments: list[str] = []
    seen: set[str] = set()

    def add(seg: str) -> None:
        norm = seg.strip()
        if norm and norm not in seen:
            seen.add(norm)
            segments.append(norm)

    stripped = text.strip()
    if stripped.startswith(("{", "[")):
        try:
            parsed = json.loads(stripped)
            collected: list[str] = []
            _collect_json_strings(parsed, collected)
            for item in collected:
                add(item)
        except (ValueError, TypeError):
            pass
    elif "{" in text or "[" in text:
        for match in _JSON_BLOCK_RE.finditer(text):
            try:
                parsed = json.loads(match.group(0))
            except (ValueError, TypeError):
                continue
            collected = []
            _collect_json_strings(parsed, collected)
            for item in collected:
                add(item)

    if "<" in text and ">" in text:
        parser = _AttributeHTMLParser()
        try:
            parser.feed(text)
            parser.close()
        except Exception:
            pass
        for item in parser.segments:
            add(item)

    if "](" in text:
        for match in _MD_LINK_TITLE_RE.finditer(text):
            alt_text = match.group(1) or ""
            title_text = match.group(3) or ""
            if alt_text.strip():
                add(alt_text)
            if title_text.strip():
                add(title_text)

    return segments
