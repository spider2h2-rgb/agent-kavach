"""Main Guard orchestrator combining input scanning, LLM classification, policy checks, audit, and approvals."""

from __future__ import annotations

import functools
import inspect
import threading
from pathlib import Path
from typing import Any, Callable, TypeVar

from pydantic import BaseModel, Field

from agentguard.approval import ApprovalHandler, AutoDenyHandler
from agentguard.audit import (
    AuditBackend,
    AuditEventRecord,
    InMemoryAuditBackend,
    prepare_audit_payload,
)
from agentguard.config import GuardConfig
from agentguard.decisions import Decision, Verdict
from agentguard.policy import PolicyEngine, PolicySet
from agentguard.scanners.input_scanner import InputScanner
from agentguard.scanners.ollama_classifier import OllamaClassifier

F = TypeVar("F", bound=Callable[..., Any])


class GuardBlocked(PermissionError):
    """Raised by @guard.protect when a tool call is blocked or denied approval."""

    def __init__(self, decision: Decision, tool_name: str, message: str | None = None) -> None:
        self.decision = decision
        self.tool_name = tool_name
        super().__init__(
            message
            or f"AgentGuard {decision.verdict.value} tool '{tool_name}': {decision.explanation}"
        )


class SessionContext(BaseModel):
    """Per-session risk tracking state."""

    session_id: str = "default"
    untrusted_content_seen: bool = False
    max_input_risk: int = 0
    flagged_sources: list[str] = Field(default_factory=list)
    input_scans: int = 0


class Guard:
    """Central AgentGuard orchestrator sitting between an AI agent and its tools."""

    def __init__(
        self,
        config: GuardConfig | None = None,
        policies: PolicySet | dict[str, Any] | str | Path | None = None,
        approval_handler: ApprovalHandler | None = None,
        audit: AuditBackend | None = None,
        classifier: OllamaClassifier | None = None,
    ) -> None:
        self.config = config or GuardConfig()
        effective_policies = policies if policies is not None else self.config.policy_path
        self.input_scanner = InputScanner(config=self.config)
        self.policy_engine = PolicyEngine(policies=effective_policies, config=self.config)
        self.approval_handler = approval_handler or AutoDenyHandler()
        self.audit: AuditBackend = audit or InMemoryAuditBackend()
        self.classifier = classifier
        self._sessions_lock = threading.Lock()
        self._sessions: dict[str, SessionContext] = {}

    def get_session(self, session_id: str = "default") -> SessionContext:
        """Return (or initialize) the SessionContext for session_id."""
        sid = session_id or "default"
        with self._sessions_lock:
            ctx = self._sessions.get(sid)
            if ctx is None:
                ctx = SessionContext(session_id=sid)
                self._sessions[sid] = ctx
            return ctx

    def _get_or_init_classifier(self) -> OllamaClassifier:
        if self.classifier is None:
            self.classifier = OllamaClassifier(config=self.config)
        return self.classifier

    def check_llm_ready(self) -> dict[str, Any]:
        """Ping local Ollama /api/tags and verify configured model availability."""
        return self._get_or_init_classifier().check_ready()

    def scan_input(
        self,
        text: str,
        source: str = "web",
        session_id: str | None = None,
    ) -> Decision:
        """Scan untrusted content before ingestion, escalate to Ollama when configured, and audit."""
        sid = session_id or "default"
        try:
            rules_decision = self.input_scanner.scan(text, source=source)
            final_decision = rules_decision

            in_uncertain_band = (
                self.config.allow_threshold <= rules_decision.risk_score < self.config.block_threshold
            )
            should_call_llm = (
                self.config.ollama_force
                or (self.config.ollama_enabled and in_uncertain_band)
            )
            if should_call_llm and rules_decision.verdict != Verdict.BLOCK:
                llm_decision = self._get_or_init_classifier().classify(text)
                # LLM may only escalate or confirm; Decision.merge guarantees non-downgrade.
                final_decision = Decision.merge(rules_decision, llm_decision)
            elif should_call_llm and rules_decision.verdict == Verdict.BLOCK:
                # Even if forced, rules BLOCK cannot be downgraded.
                final_decision = rules_decision

            if (
                final_decision.verdict != Verdict.ALLOW
                or final_decision.risk_score >= self.config.session_risk_threshold
            ):
                with self._sessions_lock:
                    ctx = self._sessions.setdefault(sid, SessionContext(session_id=sid))
                    ctx.untrusted_content_seen = True
                    ctx.max_input_risk = max(ctx.max_input_risk, final_decision.risk_score)
                    ctx.input_scans += 1
                    if source and source not in ctx.flagged_sources:
                        ctx.flagged_sources.append(source)
            else:
                with self._sessions_lock:
                    ctx = self._sessions.setdefault(sid, SessionContext(session_id=sid))
                    ctx.input_scans += 1

        except Exception as exc:
            final_decision = Decision(
                verdict=Verdict.NEEDS_APPROVAL,
                risk_score=70,
                triggered_rules=["guard_internal_failsafe"],
                explanation=f"Internal scanner error ({exc}); failing safe to NEEDS_APPROVAL.",
                layer="failsafe",
                metadata={"source": source},
            )

        args_hash, redacted_preview = prepare_audit_payload(text)
        event_id = self._safe_audit_record(
            AuditEventRecord(
                session_id=sid,
                event_type="input_scan",
                tool_name="",
                source=source,
                args_hash=args_hash,
                redacted_preview=redacted_preview,
                verdict=final_decision.verdict,
                risk_score=final_decision.risk_score,
                triggered_rules=final_decision.triggered_rules,
                explanation=final_decision.explanation,
                layer=final_decision.layer,
            )
        )
        if event_id is not None:
            final_decision.metadata["audit_event_id"] = event_id
        return final_decision

    def check_tool_call(
        self,
        tool_name: str,
        args: dict[str, Any] | None = None,
        context: SessionContext | None = None,
        session_id: str | None = None,
    ) -> Decision:
        """Evaluate a tool call against YAML policies + session context, and audit."""
        sid = session_id or (context.session_id if context else "default")
        resolved_context = context if context is not None else self.get_session(sid)
        safe_args = args if isinstance(args, dict) else {}

        try:
            decision = self.policy_engine.evaluate(
                tool_name=tool_name,
                args=safe_args,
                context=resolved_context,
            )
        except Exception as exc:
            decision = Decision(
                verdict=Verdict.NEEDS_APPROVAL,
                risk_score=70,
                triggered_rules=["guard_internal_failsafe"],
                explanation=f"Internal policy error ({exc}); failing safe to NEEDS_APPROVAL.",
                layer="failsafe",
                metadata={"tool_name": tool_name},
            )

        args_hash, redacted_preview = prepare_audit_payload(safe_args)
        event_id = self._safe_audit_record(
            AuditEventRecord(
                session_id=sid,
                event_type="tool_call",
                tool_name=tool_name,
                source="",
                args_hash=args_hash,
                redacted_preview=redacted_preview,
                verdict=decision.verdict,
                risk_score=decision.risk_score,
                triggered_rules=decision.triggered_rules,
                explanation=decision.explanation,
                layer=decision.layer,
            )
        )
        if event_id is not None:
            decision.metadata["audit_event_id"] = event_id
        decision.metadata["redacted_preview"] = redacted_preview
        return decision

    def _safe_audit_record(self, event: AuditEventRecord) -> int | str | None:
        try:
            return self.audit.record(event)
        except Exception:
            return None

    def protect(
        self,
        func: F | None = None,
        *,
        tool_name: str | None = None,
        session_id: str | None = None,
    ) -> Any:
        """Decorator protecting plain Python tool functions via check_tool_call + approval_handler."""

        def decorator(fn: F) -> F:
            sig = inspect.signature(fn)
            resolved_name = tool_name or fn.__name__

            @functools.wraps(fn)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                bound = sig.bind_partial(*args, **kwargs)
                bound.apply_defaults()
                arg_dict = dict(bound.arguments)
                decision = self.check_tool_call(
                    tool_name=resolved_name,
                    args=arg_dict,
                    session_id=session_id,
                )
                if decision.verdict == Verdict.BLOCK:
                    raise GuardBlocked(decision, resolved_name)
                if decision.verdict == Verdict.NEEDS_APPROVAL:
                    redacted = str(decision.metadata.get("redacted_preview", ""))
                    event_id = decision.metadata.get("audit_event_id")
                    approved = self.approval_handler.request(
                        decision,
                        resolved_name,
                        redacted,
                        event_id=event_id,
                    )
                    if not approved:
                        raise GuardBlocked(
                            decision,
                            resolved_name,
                            f"AgentGuard denied approval for '{resolved_name}': {decision.explanation}",
                        )
                return fn(*args, **kwargs)

            return wrapper  # type: ignore[return-value]

        if func is not None and callable(func):
            return decorator(func)
        return decorator
