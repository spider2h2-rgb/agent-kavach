"""Main Guard orchestrator combining input/output scanning, multi-turn tracking, LLM, policy, audit, alerts, and approvals."""

from __future__ import annotations

import functools
import inspect
import threading
from pathlib import Path
from typing import Any, Callable, TypeVar

from pydantic import BaseModel, Field

from agentguard.alerts import WebhookAlerter
from agentguard.approval import ApprovalHandler, AutoDenyHandler
from agentguard.audit import (
    AuditBackend,
    AuditEventRecord,
    InMemoryAuditBackend,
    prepare_audit_payload,
)
from agentguard.config import GuardConfig
from agentguard.decisions import Decision, Verdict
from agentguard.logging_utils import log_guard_event
from agentguard.policy import PolicyEngine, PolicySet
from agentguard.scanners.base import ScannerPlugin
from agentguard.scanners.input_scanner import InputScanner
from agentguard.scanners.ollama_classifier import OllamaClassifier
from agentguard.scanners.output_scanner import OutputScanner

F = TypeVar("F", bound=Callable[..., Any])


def _flatten_bound_arguments(sig: inspect.Signature, bound_args: dict[str, Any]) -> dict[str, Any]:
    """Flatten **kwargs parameters so policy checks see top-level argument keys."""
    flat: dict[str, Any] = {}
    for name, val in bound_args.items():
        param = sig.parameters.get(name)
        if param is not None and param.kind == inspect.Parameter.VAR_KEYWORD and isinstance(val, dict):
            flat.update(val)
        else:
            flat[name] = val
    return flat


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
    """Per-session risk tracking and multi-turn sliding window state."""

    session_id: str = "default"
    untrusted_content_seen: bool = False
    max_input_risk: int = 0
    flagged_sources: list[str] = Field(default_factory=list)
    input_scans: int = 0
    recent_inputs: list[str] = Field(default_factory=list)


class Guard:
    """Central AgentGuard orchestrator sitting between an AI agent and its inputs/tools/outputs."""

    def __init__(
        self,
        config: GuardConfig | None = None,
        policies: PolicySet | dict[str, Any] | str | Path | None = None,
        approval_handler: ApprovalHandler | None = None,
        audit: AuditBackend | None = None,
        classifier: OllamaClassifier | None = None,
        alerter: WebhookAlerter | None = None,
    ) -> None:
        self.config = config or GuardConfig()
        effective_policies = policies if policies is not None else self.config.policy_path
        self.input_scanner = InputScanner(config=self.config)
        self.output_scanner = OutputScanner(config=self.config)
        self.policy_engine = PolicyEngine(policies=effective_policies, config=self.config)
        self.approval_handler = approval_handler or AutoDenyHandler()
        self.audit: AuditBackend = audit or InMemoryAuditBackend()
        self.classifier = classifier
        self.alerter = alerter or (
            WebhookAlerter(
                url=self.config.webhook_url,
                verdicts=self.config.webhook_verdicts,
                fmt=self.config.webhook_format,
            )
            if self.config.webhook_url
            else None
        )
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

    def register_scanner(self, plugin: ScannerPlugin) -> None:
        """Register a custom ScannerPlugin for input scanning without modifying core code."""
        self.input_scanner.register_plugin(plugin)

    def _record_session_input(
        self,
        sid: str,
        text: str,
        source: str,
        decision: Decision,
        context: SessionContext | None = None,
    ) -> None:
        snippet = text[:500]
        target = context
        if target is None:
            with self._sessions_lock:
                target = self._sessions.setdefault(sid, SessionContext(session_id=sid))
                self._update_session_state(target, snippet, source, decision)
            return
        self._update_session_state(target, snippet, source, decision)

    def _update_session_state(
        self,
        ctx: SessionContext,
        snippet: str,
        source: str,
        decision: Decision,
    ) -> None:
        ctx.input_scans += 1
        if decision.verdict == Verdict.ALLOW:
            ctx.recent_inputs = (ctx.recent_inputs + [snippet])[-self.config.multi_turn_window :]
        else:
            # Clear fragment buffer once a multi-turn or single-turn threat is caught so
            # subsequent benign inputs in the same session are not re-flagged by old blocks.
            ctx.recent_inputs = []

        if (
            decision.verdict != Verdict.ALLOW
            or decision.risk_score >= self.config.session_risk_threshold
        ):
            ctx.untrusted_content_seen = True
            ctx.max_input_risk = max(ctx.max_input_risk, decision.risk_score)
            if source and source not in ctx.flagged_sources:
                ctx.flagged_sources.append(source)

    def _get_window_inputs(self, sid: str, context: SessionContext | None = None) -> list[str]:
        if context is not None:
            return list(context.recent_inputs[-(self.config.multi_turn_window - 1) :])
        with self._sessions_lock:
            ctx = self._sessions.get(sid)
            if ctx is None:
                return []
            return list(ctx.recent_inputs[-(self.config.multi_turn_window - 1) :])

    def _apply_multi_turn_check(
        self,
        text: str,
        source: str,
        sid: str,
        rules_decision: Decision,
        context: SessionContext | None = None,
    ) -> Decision:
        if (
            not self.config.multi_turn_enabled
            or rules_decision.verdict != Verdict.ALLOW
            or not text.strip()
        ):
            return rules_decision
        prior = self._get_window_inputs(sid, context=context)
        if not prior:
            return rules_decision
        combined_text = " ".join(prior + [text[:500]])
        combined_decision = self.input_scanner.scan(combined_text, source=source)
        if combined_decision.verdict == Verdict.ALLOW:
            return rules_decision
        mt_decision = combined_decision.model_copy(
            update={
                "triggered_rules": list(
                    dict.fromkeys(["multi_turn_split_payload", *combined_decision.triggered_rules])
                ),
                "explanation": f"Multi-turn split payload detected across recent session inputs: {combined_decision.explanation}",
                "metadata": {**combined_decision.metadata, "multi_turn_detected": True},
            }
        )
        return Decision.merge(rules_decision, mt_decision)

    def scan_input(
        self,
        text: str,
        source: str = "web",
        session_id: str | None = None,
        context: SessionContext | None = None,
    ) -> Decision:
        """Scan untrusted content before ingestion, run multi-turn & Ollama checks, and audit."""
        sid = session_id or (context.session_id if context else "default")
        try:
            rules_decision = self.input_scanner.scan(text, source=source)
            rules_decision = self._apply_multi_turn_check(
                text, source, sid, rules_decision, context=context
            )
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
                final_decision = Decision.merge(rules_decision, llm_decision)
            elif should_call_llm and rules_decision.verdict == Verdict.BLOCK:
                final_decision = rules_decision

            self._record_session_input(sid, text, source, final_decision, context=context)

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
        log_guard_event(
            final_decision,
            event_type="input_scan",
            session_id=sid,
            target=source,
            args_hash=args_hash,
        )
        self._safe_notify(
            final_decision,
            event_type="input_scan",
            session_id=sid,
            target=source,
            redacted_preview=redacted_preview,
        )
        return final_decision

    def scan_output(
        self,
        text: str,
        session_id: str | None = None,
        system_prompt_snippets: list[str] | None = None,
    ) -> Decision:
        """Scan outbound agent response for secrets, PII, prompt leaks, and exfil links."""
        sid = session_id or "default"
        try:
            decision = self.output_scanner.scan(
                text,
                system_prompt_snippets=system_prompt_snippets,
            )
        except Exception as exc:
            decision = Decision(
                verdict=Verdict.NEEDS_APPROVAL,
                risk_score=70,
                triggered_rules=["guard_internal_failsafe"],
                explanation=f"Internal output scanner error ({exc}); failing safe to NEEDS_APPROVAL.",
                layer="failsafe",
            )

        args_hash, redacted_preview = prepare_audit_payload(text)
        event_id = self._safe_audit_record(
            AuditEventRecord(
                session_id=sid,
                event_type="output_scan",
                tool_name="",
                source="assistant_output",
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
        log_guard_event(
            decision,
            event_type="output_scan",
            session_id=sid,
            target="assistant_output",
            args_hash=args_hash,
        )
        self._safe_notify(
            decision,
            event_type="output_scan",
            session_id=sid,
            target="assistant_output",
            redacted_preview=redacted_preview,
        )
        return decision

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
        log_guard_event(
            decision,
            event_type="tool_call",
            session_id=sid,
            target=tool_name,
            args_hash=args_hash,
        )
        self._safe_notify(
            decision,
            event_type="tool_call",
            session_id=sid,
            target=tool_name,
            redacted_preview=redacted_preview,
        )
        return decision

    def _safe_audit_record(self, event: AuditEventRecord) -> int | str | None:
        try:
            return self.audit.record(event)
        except Exception:
            return None

    def _safe_notify(
        self,
        decision: Decision,
        *,
        event_type: str,
        session_id: str,
        target: str,
        redacted_preview: str,
    ) -> None:
        if self.alerter is None:
            return
        try:
            self.alerter.notify(
                decision,
                event_type=event_type,
                session_id=session_id,
                target=target,
                redacted_preview=redacted_preview,
            )
        except Exception:
            pass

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
                arg_dict = _flatten_bound_arguments(sig, bound.arguments)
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
