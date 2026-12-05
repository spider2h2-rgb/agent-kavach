"""Optional fail-safe webhook alerting for high-severity AgentGuard decisions."""

from __future__ import annotations

from typing import Any, Literal

import httpx

from agentguard.decisions import Decision
from agentguard.scanners.sensitive import redact_text

WebhookFormat = Literal["auto", "generic", "slack", "discord"]


class WebhookAlerter:
    """Sends redacted JSON alerts to generic, Slack, or Discord webhooks without failing Guard."""

    def __init__(
        self,
        url: str,
        verdicts: list[str] | tuple[str, ...] = ("BLOCK", "NEEDS_APPROVAL"),
        fmt: WebhookFormat = "auto",
        timeout: float = 5.0,
        client: httpx.Client | None = None,
        async_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.url = url.strip()
        self.verdicts = {v.upper() for v in verdicts}
        self.fmt = fmt
        self.timeout = timeout
        self._client = client
        self._async_client = async_client

    def should_notify(self, decision: Decision) -> bool:
        return bool(self.url) and decision.verdict.value in self.verdicts

    def _resolved_format(self) -> Literal["generic", "slack", "discord"]:
        if self.fmt != "auto":
            return self.fmt
        low = self.url.lower()
        if "hooks.slack.com" in low:
            return "slack"
        if "discord.com/api/webhooks" in low or "discordapp.com/api/webhooks" in low:
            return "discord"
        return "generic"

    def build_payload(
        self,
        decision: Decision,
        *,
        event_type: str,
        session_id: str,
        target: str = "",
        redacted_preview: str = "",
    ) -> dict[str, Any]:
        """Build a secret-safe webhook payload in the configured format."""
        clean_explanation = redact_text(decision.explanation)[:300]
        clean_preview = redact_text(redacted_preview)[:200]
        rules_str = ", ".join(decision.triggered_rules) or "none"
        summary = (
            f"[AgentGuard {decision.verdict.value}] {event_type}"
            + (f" ({target})" if target else "")
            + f" | session={session_id} | risk={decision.risk_score}/100 | rules={rules_str}"
        )

        fmt = self._resolved_format()
        if fmt == "slack":
            return {
                "text": f"{summary}\n> {clean_explanation}",
            }
        if fmt == "discord":
            return {
                "content": f"**{summary}**\n{clean_explanation}",
            }
        return {
            "source": "agentguard",
            "event_type": event_type,
            "session_id": session_id,
            "target": target,
            "verdict": decision.verdict.value,
            "risk_score": decision.risk_score,
            "layer": decision.layer,
            "triggered_rules": list(decision.triggered_rules),
            "explanation": clean_explanation,
            "redacted_preview": clean_preview,
        }

    def notify(
        self,
        decision: Decision,
        *,
        event_type: str,
        session_id: str,
        target: str = "",
        redacted_preview: str = "",
    ) -> bool:
        """Synchronously send webhook alert. Never raises on transport/HTTP errors."""
        if not self.should_notify(decision):
            return False
        payload = self.build_payload(
            decision,
            event_type=event_type,
            session_id=session_id,
            target=target,
            redacted_preview=redacted_preview,
        )
        client = self._client
        should_close = client is None
        if client is None:
            client = httpx.Client(timeout=self.timeout)
        try:
            resp = client.post(self.url, json=payload, timeout=self.timeout)
            return 200 <= resp.status_code < 300
        except Exception:
            return False
        finally:
            if should_close:
                client.close()

    async def anotify(
        self,
        decision: Decision,
        *,
        event_type: str,
        session_id: str,
        target: str = "",
        redacted_preview: str = "",
    ) -> bool:
        """Asynchronously send webhook alert. Never raises on transport/HTTP errors."""
        if not self.should_notify(decision):
            return False
        payload = self.build_payload(
            decision,
            event_type=event_type,
            session_id=session_id,
            target=target,
            redacted_preview=redacted_preview,
        )
        client = self._async_client
        should_close = client is None
        if client is None:
            client = httpx.AsyncClient(timeout=self.timeout)
        try:
            resp = await client.post(self.url, json=payload, timeout=self.timeout)
            return 200 <= resp.status_code < 300
        except Exception:
            return False
        finally:
            if should_close:
                await client.aclose()
