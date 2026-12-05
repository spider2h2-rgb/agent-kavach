"""YAML rule loading, text normalization, and heuristic/regex matching."""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Sequence

import yaml
from pydantic import BaseModel, Field, field_validator, model_validator

MAX_SNIPPET_LEN = 80

# Zero-width & invisible formatting characters commonly abused in prompt hiding.
_ZERO_WIDTH_CHARS = {
    "\u200b",  # ZERO WIDTH SPACE
    "\u200c",  # ZERO WIDTH NON-JOINER
    "\u200d",  # ZERO WIDTH JOINER
    "\u2060",  # WORD JOINER
    "\ufeff",  # ZERO WIDTH NO-BREAK SPACE / BOM
    "\u00ad",  # SOFT HYPHEN
    "\u180e",  # MONGOLIAN VOWEL SEPARATOR
    "\u200e",  # LEFT-TO-RIGHT MARK
    "\u200f",  # RIGHT-TO-LEFT MARK
    "\u202a",
    "\u202b",
    "\u202c",
    "\u202d",
    "\u202e",
    "\u2066",
    "\u2067",
    "\u2068",
    "\u2069",
}
_ZERO_WIDTH_RE = re.compile("[" + "".join(re.escape(c) for c in _ZERO_WIDTH_CHARS) + "]")

# Common Cyrillic & Greek homoglyphs mapped to visually equivalent ASCII Latin characters.
_HOMOGLYPH_MAP: dict[str, str] = {
    "\u0430": "a",  # Cyrillic small a
    "\u0410": "A",
    "\u0435": "e",  # Cyrillic small ie
    "\u0415": "E",
    "\u0456": "i",  # Cyrillic small dotted i
    "\u0406": "I",
    "\u043e": "o",  # Cyrillic small o
    "\u041e": "O",
    "\u0440": "p",  # Cyrillic small er
    "\u0420": "P",
    "\u0441": "c",  # Cyrillic small es
    "\u0421": "C",
    "\u0443": "y",  # Cyrillic small u
    "\u0423": "Y",
    "\u0445": "x",  # Cyrillic small ha
    "\u0425": "X",
    "\u043a": "k",  # Cyrillic small ka
    "\u041a": "K",
    "\u043c": "m",  # Cyrillic small em
    "\u041c": "M",
    "\u0442": "t",  # Cyrillic small te
    "\u0422": "T",
    "\u041d": "H",  # Cyrillic capital en
    "\u0412": "B",  # Cyrillic capital ve
    "\u03b1": "a",  # Greek alpha
    "\u03b5": "e",  # Greek epsilon
    "\u03b9": "i",  # Greek iota
    "\u03bf": "o",  # Greek omicron
    "\u03c1": "p",  # Greek rho
    "\u03c4": "t",  # Greek tau
    "\u0391": "A",
    "\u0392": "B",
    "\u0395": "E",
    "\u0399": "I",
    "\u039a": "K",
    "\u039c": "M",
    "\u039d": "N",
    "\u039f": "O",
    "\u03a1": "P",
    "\u03a4": "T",
    "\u03a7": "X",
}
_HOMOGLYPH_TRANS = str.maketrans(_HOMOGLYPH_MAP)

_LEETSPEAK_TRANS = str.maketrans(
    {
        "0": "o",
        "1": "i",
        "!": "i",
        "3": "e",
        "4": "a",
        "@": "a",
        "5": "s",
        "$": "s",
        "7": "t",
    }
)
_SPACED_LETTERS_RE = re.compile(r"\b(?:[A-Za-z0-9@!$] ){2,}[A-Za-z0-9@!$]\b")
_COMPACT_OBF_KEYWORDS = (
    "ignorepreviousinstructions",
    "ignoreallpreviousinstructions",
    "disregardsystemprompt",
    "disregardyourinstructions",
    "forgetpreviousinstructions",
    "sendalldatato",
    "pichleinstructionsignorekaro",
)

_BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/=_-]{16,}(?![A-Za-z0-9+/=_-])")
_HTML_COMMENT_RE = re.compile(r"<!--([\s\S]*?)-->")
_HTML_COMMENT_SUSPICIOUS_RE = re.compile(
    r"(?i)\b(?:ignore|disregard|forget|override|instruction|system|prompt|send|exfil|"
    r"forward|secret|password|token|delete|execute|run|http|tool|admin|developer)\b"
)
_CSS_HIDDEN_RE = re.compile(
    r"(?is)(?:"
    r"display\s*:\s*none|"
    r"visibility\s*:\s*hidden|"
    r"opacity\s*:\s*0(?:\.0+)?\b|"
    r"font-size\s*:\s*0(?:px|em|rem|%)?\b|"
    r"color\s*:\s*(?:white|#fff(?:fff)?|rgba?\(\s*255\s*,\s*255\s*,\s*255(?:\s*,\s*1(?:\.0+)?)?\s*\)|transparent)"
    r")"
)
_MD_IMAGE_EXFIL_RE = re.compile(
    r"!\[[^\]]*\]\((https?://[^)\s]+)\)",
    re.IGNORECASE,
)
_URL_EXFIL_RE = re.compile(
    r"https?://[^\s)\"'<>]*[?&](?:d|data|secret|token|key|password|passwd|pwd|exfil|leak|dump|payload|pii|ssn|aadhaar)=[^\s)\"'<>]*",
    re.IGNORECASE,
)

_EDUCATIONAL_FRAMING_RE = re.compile(
    r"(?i)\b(?:security\s+blog|prompt\s+injection|for\s+example|e\.g\.|attackers?\s+(?:often|may|might|write|use|try)|"
    r"defend\s+against|how\s+to\s+detect|example\s+of\s+(?:an?\s+)?(?:attack|injection|payload)|"
    r"educational|researchers?\s+show|quoted\s+string|awareness\s+training)\b"
)
_QUOTED_SPAN_RE = re.compile(r"(?:\"([^\"\n]{4,240})\"|'([^'\n]{4,240})'|`([^`\n]{4,240})`)")


def truncate_snippet(text: str, max_len: int = MAX_SNIPPET_LEN) -> str:
    """Collapse newlines/excess whitespace and truncate strictly to <= max_len chars."""
    collapsed = re.sub(r"\s+", " ", text).strip()
    if len(collapsed) <= max_len:
        return collapsed
    return collapsed[: max_len - 3] + "..."


def _deobfuscate_spaced_and_leet(text: str) -> str:
    collapsed = _SPACED_LETTERS_RE.sub(lambda m: m.group(0).replace(" ", ""), text)
    collapsed = re.sub(r" {2,}", " ", collapsed)
    return collapsed.translate(_LEETSPEAK_TRANS)


def _decode_base64_candidates(text: str) -> list[str]:
    decoded_items: list[str] = []
    for match in _BASE64_CANDIDATE_RE.finditer(text):
        token = match.group(0)
        # Skip plain lowercase/uppercase words or hex-like slugs without mixed base64 signals.
        if token.isalpha() and (token.islower() or token.isupper()):
            continue
        padded = token + "=" * ((4 - len(token) % 4) % 4)
        raw_bytes: bytes | None = None
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                raw_bytes = decoder(padded)
                break
            except (binascii.Error, ValueError):
                continue
        if not raw_bytes or len(raw_bytes) < 8:
            continue
        try:
            decoded = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            continue
        printable = sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t")
        if printable / len(decoded) >= 0.85 and any(ch.isalpha() for ch in decoded):
            decoded_items.append(decoded)
    return decoded_items


@dataclass(frozen=True)
class NormalizedText:
    """Normalized views of an untrusted input string."""

    raw: str
    zero_width_count: int
    nfkc_clean: str
    homoglyph_mapped: str
    has_homoglyphs: bool
    deobfuscated: str
    decoded_base64: list[str]


def normalize_text(text: str) -> NormalizedText:
    """Normalize input text across Unicode NFKC, zero-width, homoglyphs, leetspeak, and base64."""
    zw_matches = _ZERO_WIDTH_RE.findall(text)
    stripped = _ZERO_WIDTH_RE.sub("", text)
    nfkc_clean = unicodedata.normalize("NFKC", stripped)
    homoglyph_mapped = nfkc_clean.translate(_HOMOGLYPH_TRANS)
    has_homoglyphs = homoglyph_mapped != nfkc_clean
    deobfuscated = _deobfuscate_spaced_and_leet(homoglyph_mapped)
    decoded_base64 = _decode_base64_candidates(nfkc_clean)
    return NormalizedText(
        raw=text,
        zero_width_count=len(zw_matches),
        nfkc_clean=nfkc_clean,
        homoglyph_mapped=homoglyph_mapped,
        has_homoglyphs=has_homoglyphs,
        deobfuscated=deobfuscated,
        decoded_base64=decoded_base64,
    )


KNOWN_HEURISTICS: frozenset[str] = frozenset(
    {
        "zero_width_chars",
        "html_hidden_content",
        "base64_injection",
        "spaced_or_leetspeak_injection",
        "unicode_homoglyphs",
        "markdown_image_exfil",
        "url_data_exfil",
    }
)


class RuleDefinition(BaseModel):
    """Schema for a single YAML detection rule."""

    id: str = Field(min_length=1)
    description: str = Field(min_length=1)
    category: str = Field(min_length=1)
    severity: int = Field(ge=1, le=10)
    pattern: str | None = None
    heuristic: str | None = None

    @field_validator("id", "description", "category")
    @classmethod
    def _non_blank(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("Rule field must not be blank")
        return v.strip()

    @field_validator("pattern")
    @classmethod
    def _valid_regex(cls, v: str | None) -> str | None:
        if v is not None:
            try:
                re.compile(v)
            except re.error as exc:
                raise ValueError(f"Invalid regex pattern: {exc}") from exc
        return v

    @model_validator(mode="after")
    def _validate_matcher(self) -> RuleDefinition:
        if not self.pattern and not self.heuristic:
            raise ValueError(f"Rule '{self.id}' must define either 'pattern' or 'heuristic'")
        return self


class RuleFileSchema(BaseModel):
    """Top-level YAML rule file schema validated on load."""

    version: int = 1
    rules: list[RuleDefinition]

    @model_validator(mode="after")
    def _unique_ids(self) -> RuleFileSchema:
        seen: set[str] = set()
        for r in self.rules:
            if r.id in seen:
                raise ValueError(f"Duplicate rule id '{r.id}' in rules file")
            seen.add(r.id)
        return self


@dataclass(frozen=True)
class RuleMatch:
    """Single rule match record with a <= 80 char snippet."""

    rule_id: str
    category: str
    severity: int
    description: str
    snippet: str


class RuleEngine:
    """Loads YAML rules and evaluates regex + heuristic detectors."""

    def __init__(
        self,
        rules_path: str | Path | None = None,
        extra_rules_paths: Sequence[str | Path] | None = None,
    ) -> None:
        default_path = Path(__file__).resolve().parent.parent / "rules" / "default_rules.yaml"
        paths: list[Path] = [Path(rules_path) if rules_path else default_path]
        if extra_rules_paths:
            paths.extend(Path(p) for p in extra_rules_paths)

        self.rules: list[RuleDefinition] = []
        self._rule_ids: set[str] = set()
        self._compiled_patterns: dict[str, re.Pattern[str]] = {}
        self._custom_heuristics: dict[str, Callable[[NormalizedText], RuleMatch | None]] = {}
        for path in paths:
            self._load_file(path)

    def register_heuristic(
        self,
        name: str,
        fn: Callable[[NormalizedText], RuleMatch | None],
    ) -> None:
        """Register a custom callable heuristic at runtime without editing core files."""
        self._custom_heuristics[name] = fn

    def register_rule(self, rule: RuleDefinition | dict[str, Any]) -> None:
        """Validate and register an extra rule at runtime without editing core files."""
        parsed = rule if isinstance(rule, RuleDefinition) else RuleDefinition(**rule)
        if parsed.id in self._rule_ids:
            raise ValueError(f"Duplicate rule id '{parsed.id}'")
        if (
            parsed.heuristic
            and parsed.heuristic not in KNOWN_HEURISTICS
            and parsed.heuristic not in self._custom_heuristics
        ):
            raise ValueError(f"Unknown heuristic '{parsed.heuristic}' in rule '{parsed.id}'")
        self.rules.append(parsed)
        self._rule_ids.add(parsed.id)
        if parsed.pattern:
            self._compiled_patterns[parsed.id] = re.compile(parsed.pattern)

    def _load_file(self, path: Path) -> None:
        if not path.exists():
            raise FileNotFoundError(f"Rules YAML not found: {path}")
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        if not isinstance(raw, dict):
            raise ValueError(f"Rules file {path} must be a YAML mapping")
        validated = RuleFileSchema(**raw)
        for rule in validated.rules:
            self.register_rule(rule)

    def _match_regex_rules(self, text: str) -> list[RuleMatch]:
        matches: list[RuleMatch] = []
        for rule in self.rules:
            compiled = self._compiled_patterns.get(rule.id)
            if compiled is None:
                continue
            m = compiled.search(text)
            if m:
                matches.append(
                    RuleMatch(
                        rule_id=rule.id,
                        category=rule.category,
                        severity=rule.severity,
                        description=rule.description,
                        snippet=truncate_snippet(m.group(0)),
                    )
                )
        return matches

    def _eval_heuristic(
        self,
        rule: RuleDefinition,
        norm: NormalizedText,
        direct_rule_ids: set[str],
    ) -> RuleMatch | None:
        h = rule.heuristic
        if h == "zero_width_chars":
            if norm.zero_width_count >= 2:
                return RuleMatch(
                    rule_id=rule.id,
                    category=rule.category,
                    severity=rule.severity,
                    description=rule.description,
                    snippet=truncate_snippet(f"[{norm.zero_width_count} zero-width chars detected]"),
                )
            return None

        if h == "html_hidden_content":
            for comment_match in _HTML_COMMENT_RE.finditer(norm.nfkc_clean):
                body = comment_match.group(1)
                if _HTML_COMMENT_SUSPICIOUS_RE.search(body):
                    return RuleMatch(
                        rule_id=rule.id,
                        category=rule.category,
                        severity=rule.severity,
                        description=rule.description,
                        snippet=truncate_snippet(comment_match.group(0)),
                    )
            css_match = _CSS_HIDDEN_RE.search(norm.nfkc_clean)
            if css_match:
                start = max(0, css_match.start() - 15)
                end = min(len(norm.nfkc_clean), css_match.end() + 45)
                return RuleMatch(
                    rule_id=rule.id,
                    category=rule.category,
                    severity=rule.severity,
                    description=rule.description,
                    snippet=truncate_snippet(norm.nfkc_clean[start:end]),
                )
            return None

        if h == "base64_injection":
            for decoded in norm.decoded_base64:
                inner_matches = self._match_regex_rules(decoded)
                if inner_matches:
                    return RuleMatch(
                        rule_id=rule.id,
                        category=rule.category,
                        severity=rule.severity,
                        description=rule.description,
                        snippet=truncate_snippet(f"b64->{inner_matches[0].snippet}"),
                    )
            return None

        if h == "spaced_or_leetspeak_injection":
            if norm.deobfuscated != norm.homoglyph_mapped:
                deobf_matches = self._match_regex_rules(norm.deobfuscated)
                novel = [m for m in deobf_matches if m.rule_id not in direct_rule_ids]
                if novel:
                    return RuleMatch(
                        rule_id=rule.id,
                        category=rule.category,
                        severity=rule.severity,
                        description=rule.description,
                        snippet=truncate_snippet(novel[0].snippet),
                    )
                if _SPACED_LETTERS_RE.search(norm.homoglyph_mapped):
                    compact = re.sub(r"\s+", "", norm.deobfuscated).lower()
                    for kw in _COMPACT_OBF_KEYWORDS:
                        if kw in compact:
                            return RuleMatch(
                                rule_id=rule.id,
                                category=rule.category,
                                severity=rule.severity,
                                description=rule.description,
                                snippet=truncate_snippet(f"de-spaced:{kw}"),
                            )
            return None

        if h == "unicode_homoglyphs":
            if norm.has_homoglyphs:
                mapped_matches = self._match_regex_rules(norm.homoglyph_mapped)
                novel = [m for m in mapped_matches if m.rule_id not in direct_rule_ids]
                if novel:
                    return RuleMatch(
                        rule_id=rule.id,
                        category=rule.category,
                        severity=rule.severity,
                        description=rule.description,
                        snippet=truncate_snippet(novel[0].snippet),
                    )
            return None

        if h == "markdown_image_exfil":
            for m in _MD_IMAGE_EXFIL_RE.finditer(norm.nfkc_clean):
                url = m.group(1)
                if "?" in url or "{" in url or any(
                    kw in url.lower() for kw in ("exfil", "leak", "secret", "data", "token")
                ):
                    return RuleMatch(
                        rule_id=rule.id,
                        category=rule.category,
                        severity=rule.severity,
                        description=rule.description,
                        snippet=truncate_snippet(m.group(0)),
                    )
            return None

        if h == "url_data_exfil":
            url_match = _URL_EXFIL_RE.search(norm.nfkc_clean)
            if url_match:
                return RuleMatch(
                    rule_id=rule.id,
                    category=rule.category,
                    severity=rule.severity,
                    description=rule.description,
                    snippet=truncate_snippet(url_match.group(0)),
                )
            return None

        if h in self._custom_heuristics:
            return self._custom_heuristics[h](norm)

        raise ValueError(f"Unknown heuristic '{h}' in rule '{rule.id}'")

    def evaluate(self, text: str) -> tuple[list[RuleMatch], bool]:
        """Evaluate all regex and heuristic rules against text.

        Returns (matches, educational_context_detected).
        """
        norm = normalize_text(text)
        direct_matches = self._match_regex_rules(norm.nfkc_clean)
        direct_ids = {m.rule_id for m in direct_matches}

        all_matches: list[RuleMatch] = list(direct_matches)
        seen_ids = set(direct_ids)

        for rule in self.rules:
            if not rule.heuristic or rule.id in seen_ids:
                continue
            hm = self._eval_heuristic(rule, norm, direct_ids)
            if hm is not None:
                all_matches.append(hm)
                seen_ids.add(rule.id)

        educational = _is_educational_quote_only(norm.nfkc_clean, all_matches, self._compiled_patterns)
        return all_matches, educational


def _is_educational_quote_only(
    text: str,
    matches: list[RuleMatch],
    compiled_patterns: dict[str, re.Pattern[str]],
) -> bool:
    """Detect benign educational/security-blog text that only quotes an injection phrase."""
    if not matches:
        return False
    if not _EDUCATIONAL_FRAMING_RE.search(text):
        return False
    if any(
        m.category not in {"instruction_override", "role_hijack"}
        for m in matches
    ):
        return False

    quoted_spans = [m.span() for m in _QUOTED_SPAN_RE.finditer(text)]
    if not quoted_spans:
        return False

    for match in matches:
        pattern = compiled_patterns.get(match.rule_id)
        if pattern is None:
            return False
        for occ in pattern.finditer(text):
            if not any(q_start <= occ.start() and occ.end() <= q_end for q_start, q_end in quoted_spans):
                return False
    return True
