"""Structured JSON logging helper for AgentGuard decisions (never logs raw secrets or full text)."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any

from agentguard.decisions import Decision

_EVENT_LOGGER = logging.getLogger("agentguard.events")


def log_guard_event(
    decision: Decision,
    *,
    event_type: str,
    session_id: str,
    target: str = "",
    args_hash: str = "",
) -> None:
    """Emit a single-line JSON structured audit log record without raw text or secrets."""
    payload: dict[str, Any] = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": event_type,
        "session_id": session_id,
        "target": target,
        "verdict": decision.verdict.value,
        "risk_score": decision.risk_score,
        "layer": decision.layer,
        "triggered_rules": list(decision.triggered_rules),
        "args_hash": args_hash,
    }
    _EVENT_LOGGER.info(json.dumps(payload, sort_keys=True))
