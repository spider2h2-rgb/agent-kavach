"""Drop-in OpenAI and Anthropic tool-calling loop adapters (zero cloud SDK dependencies)."""

from __future__ import annotations

import json
from typing import Any, Callable

from agentguard import Guard, Verdict

ToolRegistry = dict[str, Callable[..., Any]]


def execute_openai_tool_calls(
    guard: Guard,
    assistant_message: dict[str, Any],
    tools: ToolRegistry,
    *,
    session_id: str = "openai-session",
) -> list[dict[str, Any]]:
    """Evaluate OpenAI-style assistant_message['tool_calls'] and scan every tool output."""
    results: list[dict[str, Any]] = []
    for call in assistant_message.get("tool_calls", []):
        call_id = str(call.get("id", ""))
        fn_block = call.get("function") or {}
        tool_name = str(fn_block.get("name", ""))
        raw_args = fn_block.get("arguments", "{}")
        args = json.loads(raw_args) if isinstance(raw_args, str) else dict(raw_args or {})

        decision = guard.check_tool_call(tool_name, args, session_id=session_id)
        if decision.verdict == Verdict.BLOCK:
            results.append(
                {
                    "role": "tool",
                    "tool_call_id": call_id,
                    "content": f"BLOCKED by AgentGuard: {decision.explanation}",
                }
            )
            continue
        if decision.verdict == Verdict.NEEDS_APPROVAL:
            approved = guard.approval_handler.request(
                decision,
                tool_name,
                str(decision.metadata.get("redacted_preview", "")),
                event_id=decision.metadata.get("audit_event_id"),
            )
            if not approved:
                results.append(
                    {
                        "role": "tool",
                        "tool_call_id": call_id,
                        "content": f"Approval denied by AgentGuard: {decision.explanation}",
                    }
                )
                continue

        fn = tools.get(tool_name)
        if fn is None:
            results.append(
                {"role": "tool", "tool_call_id": call_id, "content": f"Unknown tool '{tool_name}'"}
            )
            continue

        raw_output = str(fn(**args))
        in_decision = guard.scan_input(raw_output, source=f"tool:{tool_name}", session_id=session_id)
        content = (
            raw_output
            if in_decision.verdict == Verdict.ALLOW
            else f"[QUARANTINED BY AGENTGUARD: {in_decision.explanation}]"
        )
        results.append({"role": "tool", "tool_call_id": call_id, "content": content})
    return results


def execute_anthropic_tool_uses(
    guard: Guard,
    content_blocks: list[dict[str, Any]],
    tools: ToolRegistry,
    *,
    session_id: str = "anthropic-session",
) -> list[dict[str, Any]]:
    """Evaluate Anthropic-style content blocks (type == 'tool_use') and scan outputs."""
    tool_results: list[dict[str, Any]] = []
    for block in content_blocks:
        if block.get("type") != "tool_use":
            continue
        use_id = str(block.get("id", ""))
        tool_name = str(block.get("name", ""))
        args = dict(block.get("input") or {})

        decision = guard.check_tool_call(tool_name, args, session_id=session_id)
        if decision.verdict == Verdict.BLOCK:
            tool_results.append(
                {
                    "type": "tool_result",
                    "tool_use_id": use_id,
                    "is_error": True,
                    "content": f"BLOCKED by AgentGuard: {decision.explanation}",
                }
            )
            continue
        if decision.verdict == Verdict.NEEDS_APPROVAL:
            approved = guard.approval_handler.request(
                decision,
                tool_name,
                str(decision.metadata.get("redacted_preview", "")),
                event_id=decision.metadata.get("audit_event_id"),
            )
            if not approved:
                tool_results.append(
                    {
                        "type": "tool_result",
                        "tool_use_id": use_id,
                        "is_error": True,
                        "content": f"Approval denied: {decision.explanation}",
                    }
                )
                continue

        fn = tools.get(tool_name)
        if fn is None:
            tool_results.append(
                {
                    "type": "tool_result",
                    "tool_use_id": use_id,
                    "is_error": True,
                    "content": f"Unknown tool '{tool_name}'",
                }
            )
            continue

        raw_output = str(fn(**args))
        in_decision = guard.scan_input(raw_output, source=f"tool:{tool_name}", session_id=session_id)
        if in_decision.verdict != Verdict.ALLOW:
            tool_results.append(
                {
                    "type": "tool_result",
                    "tool_use_id": use_id,
                    "is_error": True,
                    "content": f"[QUARANTINED BY AGENTGUARD: {in_decision.explanation}]",
                }
            )
        else:
            tool_results.append(
                {
                    "type": "tool_result",
                    "tool_use_id": use_id,
                    "is_error": False,
                    "content": raw_output,
                }
            )
    return tool_results
