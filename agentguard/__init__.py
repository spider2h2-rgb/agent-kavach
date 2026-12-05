"""AgentGuard core defensive guardrail package (framework-agnostic)."""

from agentguard.alerts import WebhookAlerter
from agentguard.async_guard import AsyncGuard
from agentguard.config import GuardConfig
from agentguard.decisions import Decision, Verdict
from agentguard.guard import Guard, GuardBlocked, SessionContext
from agentguard.scanners.base import ScannerPlugin

__all__ = [
    "AsyncGuard",
    "Decision",
    "Guard",
    "GuardBlocked",
    "GuardConfig",
    "ScannerPlugin",
    "SessionContext",
    "Verdict",
    "WebhookAlerter",
]
