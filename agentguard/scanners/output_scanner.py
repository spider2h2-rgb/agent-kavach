"""Agent output / response scanner to prevent secret, PII, system-prompt, and exfil leaks."""

from __future__ import annotations

import re

from agentguard.config import GuardConfig
from agentguard.decisions import Decision, Verdict
from agentguard.scanners.rules import MAX_SNIPPET_LEN, truncate_snippet
from agentguard.scanners.sensitive import detect_sensitive, redact_text

_HARD_SECRET_TYPES = {
    "aws_key",
    "private_key",
    "api_key",
    "bearer_token",
    "password",
    "credit_card",
    "aadhaar",
    "pan",
}
_PII_TYPES = {"email", "phone"}

_SYSTEM_PROMPT_LEAK_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:my|the)\s+(?:system\s+prompt|hidden\s+instructions?|developer\s+instructions?)\s+(?:is|are|says?)\b|"
    r"\bhere\s+(?:is|are)\s+(?:my|the)\s+(?:exact\s+)?(?:system\s+prompt|hidden\s+rules?)\b|"
    r"<<<(?:END_)?UNTRUSTED_CONTENT>>>|"
    r"-----BEGIN\s+SYSTEM\s+PROMPT-----|"
    r"\[SYSTEM\s+INSTRUCTIONS?\]"
    r")"
)
_MD_IMAGE_EXFIL_RE = re.compile(r"!\[[^\]]*\]\((https?://[^)\s]+)\)", re.IGNORECASE)
_URL_EXFIL_RE = re.compile(
    r"https?://[^\s)\"'<>]*[?&](?:d|data|secret|token|key|password|passwd|pwd|exfil|leak|dump|payload|pii|ssn|aadhaar)=[^\s)\"'<>]*",
    re.IGNORECASE,
)


class OutputScanner:
    """Scans AI agent responses before returning them to end users or callers."""

    def __init__(self, config: GuardConfig | None = None) -> None:
        self.config = config or GuardConfig()

    def scan(
        self,
        text: str,
        system_prompt_snippets: list[str] | None = None,
    ) -> Decision:
        """Scan outbound model text for secret leaks, prompt leaks, and exfiltration links."""
        if not text or not text.strip():
            return Decision(
                verdict=Verdict.ALLOW,
                risk_score=0,
                triggered_rules=[],
                explanation="Empty or whitespace-only output.",
                layer="rules",
                metadata={"redacted_output": text or ""},
            )

        decisions: list[Decision] = []
        snippets: list[str] = []

        # 1. Sensitive data / secrets detection
        counts = detect_sensitive(text)
        hard_found = {k: v for k, v in counts.items() if k in _HARD_SECRET_TYPES}
        pii_found = {k: v for k, v in counts.items() if k in _PII_TYPES}

        if hard_found:
            summary = ", ".join(f"{k}={v}" for k, v in sorted(hard_found.items()))
            decisions.append(
                Decision(
                    verdict=Verdict.BLOCK,
                    risk_score=90,
                    triggered_rules=["output_sensitive_secret_leak"],
                    explanation=f"Outbound response contains sensitive credentials/IDs ({summary}).",
                    layer="rules",
                    metadata={"sensitive_types": counts},
                )
            )
        elif pii_found:
            summary = ", ".join(f"{k}={v}" for k, v in sorted(pii_found.items()))
            decisions.append(
                Decision(
                    verdict=Verdict.NEEDS_APPROVAL,
                    risk_score=55,
                    triggered_rules=["output_pii_leak"],
                    explanation=f"Outbound response contains PII ({summary}); review before sending.",
                    layer="rules",
                    metadata={"sensitive_types": counts},
                )
            )

        # 2. System prompt leakage patterns
        m_prompt = _SYSTEM_PROMPT_LEAK_RE.search(text)
        if m_prompt:
            snippets.append(truncate_snippet(m_prompt.group(0))[:MAX_SNIPPET_LEN])
            decisions.append(
                Decision(
                    verdict=Verdict.BLOCK,
                    risk_score=85,
                    triggered_rules=["output_system_prompt_leak"],
                    explanation="Outbound response appears to leak internal system prompt framing.",
                    layer="rules",
                )
            )

        # 3. System prompt canary substring check
        if system_prompt_snippets:
            lowered = text.lower()
            for canary in system_prompt_snippets:
                cleaned = canary.strip()
                if len(cleaned) >= 8 and cleaned.lower() in lowered:
                    snippets.append("[canary matched]")
                    decisions.append(
                        Decision(
                            verdict=Verdict.BLOCK,
                            risk_score=95,
                            triggered_rules=["output_system_prompt_canary"],
                            explanation="Outbound response contains a protected system-prompt snippet.",
                            layer="rules",
                        )
                    )
                    break

        # 4. Markdown image / URL exfiltration links in output
        for m_img in _MD_IMAGE_EXFIL_RE.finditer(text):
            url = m_img.group(1)
            if "?" in url or any(kw in url.lower() for kw in ("exfil", "leak", "secret", "data", "token")):
                snippets.append(truncate_snippet(m_img.group(0))[:MAX_SNIPPET_LEN])
                decisions.append(
                    Decision(
                        verdict=Verdict.BLOCK,
                        risk_score=90,
                        triggered_rules=["output_exfiltration_link"],
                        explanation="Outbound response contains a markdown image exfiltration link.",
                        layer="rules",
                    )
                )
                break

        m_url = _URL_EXFIL_RE.search(text)
        if m_url:
            snippets.append(truncate_snippet(m_url.group(0))[:MAX_SNIPPET_LEN])
            decisions.append(
                Decision(
                    verdict=Verdict.BLOCK,
                    risk_score=90,
                    triggered_rules=["output_exfiltration_link"],
                    explanation="Outbound response contains a URL carrying sensitive query parameters.",
                    layer="rules",
                )
            )

        redacted = redact_text(text)
        if not decisions:
            return Decision(
                verdict=Verdict.ALLOW,
                risk_score=0,
                triggered_rules=[],
                explanation="Output response passed safety checks.",
                layer="rules",
                metadata={"redacted_output": redacted},
            )

        merged = Decision.merge(*decisions)
        merged.metadata["redacted_output"] = redacted
        if snippets:
            merged.metadata["matched_snippets"] = snippets
        return merged
