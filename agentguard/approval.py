"""Approval handlers for NEEDS_APPROVAL tool-call decisions."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Callable

from agentguard.decisions import Decision


class ApprovalHandler(ABC):
    """Abstract handler invoked when a tool call returns NEEDS_APPROVAL."""

    @abstractmethod
    def request(
        self,
        decision: Decision,
        tool_name: str,
        redacted_args: str,
        event_id: Any = None,
    ) -> bool:
        """Return True if approved, False if denied or timed out."""


class AutoDenyHandler(ApprovalHandler):
    """Default non-interactive approval handler that fails safe by denying."""

    def request(
        self,
        decision: Decision,
        tool_name: str,
        redacted_args: str,
        event_id: Any = None,
    ) -> bool:
        return False


class CLIApprovalHandler(ApprovalHandler):
    """Interactive terminal approval handler prompting the operator [y/N]."""

    def __init__(
        self,
        input_fn: Callable[[str], str] = input,
        output_fn: Callable[[str], None] = print,
    ) -> None:
        self._input = input_fn
        self._output = output_fn

    def request(
        self,
        decision: Decision,
        tool_name: str,
        redacted_args: str,
        event_id: Any = None,
    ) -> bool:
        self._output(
            f"\n[AgentGuard] Approval required for tool '{tool_name}' "
            f"(risk={decision.risk_score}, rules={decision.triggered_rules})"
        )
        self._output(f"Reason: {decision.explanation}")
        self._output(f"Args (redacted): {redacted_args}")
        try:
            answer = self._input("Approve execution? [y/N]: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            return False
        return answer in {"y", "yes"}
