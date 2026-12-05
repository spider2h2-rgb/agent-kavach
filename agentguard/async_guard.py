"""AsyncGuard orchestrator for async Python agents (LangGraph, FastAPI, MCP servers)."""

from __future__ import annotations

import functools
import inspect
from pathlib import Path
from typing import Any, Callable, TypeVar

from agentguard.alerts import WebhookAlerter
from agentguard.approval import ApprovalHandler
from agentguard.audit import AuditBackend, AuditEventRecord, prepare_audit_payload
from agentguard.config import GuardConfig
from agentguard.decisions import Decision, Verdict
from agentguard.guard import Guard, GuardBlocked, SessionContext, _flatten_bound_arguments
from agentguard.policy import PolicySet
from agentguard.scanners.ollama_classifier import OllamaClassifier

F = TypeVar("F", bound=Callable[..., Any])


class AsyncGuard(Guard):
    """Async counterpart to Guard using OllamaClassifier.aclassify and WebhookAlerter.anotify."""

    def __init__(
        self,
        config: GuardConfig | None = None,
        policies: PolicySet | dict[str, Any] | str | Path | None = None,
        approval_handler: ApprovalHandler | None = None,
        audit: AuditBackend | None = None,
        classifier: OllamaClassifier | None = None,
        alerter: WebhookAlerter | None = None,
    ) -> None:
        super().__init__(
            config=config,
            policies=policies,
            approval_handler=approval_handler,
            audit=audit,
            classifier=classifier,
            alerter=alerter,
        )

    async def acheck_llm_ready(self) -> dict[str, Any]:
        """Asynchronously ping local Ollama /api/tags and verify model availability."""
        return await self._get_or_init_classifier().acheck_ready()

    async def ascan_input(
        self,
        text: str,
        source: str = "web",
        session_id: str | None = None,
        context: SessionContext | None = None,
    ) -> Decision:
        """Async version of scan_input using httpx.AsyncClient for Ollama + webhook alerts."""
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
                llm_decision = await self._get_or_init_classifier().aclassify(text)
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
        await self._asafe_notify(
            final_decision,
            event_type="input_scan",
            session_id=sid,
            target=source,
            redacted_preview=redacted_preview,
        )
        return final_decision

    async def ascan_output(
        self,
        text: str,
        session_id: str | None = None,
        system_prompt_snippets: list[str] | None = None,
    ) -> Decision:
        """Async version of scan_output."""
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
        await self._asafe_notify(
            decision,
            event_type="output_scan",
            session_id=sid,
            target="assistant_output",
            redacted_preview=redacted_preview,
        )
        return decision

    async def acheck_tool_call(
        self,
        tool_name: str,
        args: dict[str, Any] | None = None,
        context: SessionContext | None = None,
        session_id: str | None = None,
    ) -> Decision:
        """Async version of check_tool_call with async webhook notification."""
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
        await self._asafe_notify(
            decision,
            event_type="tool_call",
            session_id=sid,
            target=tool_name,
            redacted_preview=redacted_preview,
        )
        return decision

    async def _asafe_notify(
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
            await self.alerter.anotify(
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
        """Decorator protecting async or sync tool functions."""

        def decorator(fn: F) -> F:
            sig = inspect.signature(fn)
            resolved_name = tool_name or fn.__name__

            if inspect.iscoroutinefunction(fn):

                @functools.wraps(fn)
                async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                    bound = sig.bind_partial(*args, **kwargs)
                    bound.apply_defaults()
                    decision = await self.acheck_tool_call(
                        tool_name=resolved_name,
                        args=_flatten_bound_arguments(sig, bound.arguments),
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
                    return await fn(*args, **kwargs)

                return async_wrapper  # type: ignore[return-value]

            return super(AsyncGuard, self).protect(fn, tool_name=tool_name, session_id=session_id)

        if func is not None and callable(func):
            return decorator(func)
        return decorator
