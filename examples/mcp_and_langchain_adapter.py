"""Framework-agnostic drop-in adapters for MCP tool servers, LangChain-style tools, and AsyncGuard."""

from __future__ import annotations

import asyncio
from typing import Any, Awaitable, Callable

from agentguard import AsyncGuard, Guard, GuardBlocked, Verdict


def guard_mcp_tool_call(
    guard: Guard,
    tool_name: str,
    arguments: dict[str, Any],
    handler: Callable[[dict[str, Any]], Any],
    *,
    session_id: str = "mcp-session",
) -> dict[str, Any]:
    """Wrap an MCP server tool invocation with input/policy/output guardrails."""
    decision = guard.check_tool_call(tool_name, arguments, session_id=session_id)
    if decision.verdict == Verdict.BLOCK:
        return {
            "isError": True,
            "content": [{"type": "text", "text": f"Blocked by AgentGuard: {decision.explanation}"}],
        }
    if decision.verdict == Verdict.NEEDS_APPROVAL:
        approved = guard.approval_handler.request(
            decision,
            tool_name,
            str(decision.metadata.get("redacted_preview", "")),
            event_id=decision.metadata.get("audit_event_id"),
        )
        if not approved:
            return {
                "isError": True,
                "content": [{"type": "text", "text": f"Approval denied: {decision.explanation}"}],
            }

    raw_result = handler(arguments)
    result_text = str(raw_result)
    scan_in = guard.scan_input(result_text, source=f"mcp:{tool_name}", session_id=session_id)
    if scan_in.verdict == Verdict.BLOCK:
        return {
            "isError": True,
            "content": [{"type": "text", "text": f"Tool output quarantined: {scan_in.explanation}"}],
        }
    return {"isError": False, "content": [{"type": "text", "text": result_text}]}


def guard_langchain_tool(
    guard: Guard,
    tool_name: str,
    fn: Callable[..., Any],
    *,
    session_id: str = "lc-session",
) -> Callable[..., Any]:
    """Wrap a LangChain/callable tool function so arguments and outputs are scanned."""

    @guard.protect(tool_name=tool_name, session_id=session_id)
    def _protected(**kwargs: Any) -> Any:
        return fn(**kwargs)

    return _protected


async def async_agent_flow_demo() -> None:
    """Demonstrate AsyncGuard protecting async tool execution and final assistant response."""
    aguard = AsyncGuard(policies="examples/policies.yaml")

    @aguard.protect(tool_name="read_url", session_id="async-demo")
    async def fetch_doc(url: str) -> str:
        return f"Release notes from {url}: v2.5 released."

    async def call_protected_mcp_async(
        tool_name: str,
        args: dict[str, Any],
        fn: Callable[[dict[str, Any]], Awaitable[str]],
    ) -> str:
        d = await aguard.acheck_tool_call(tool_name, args, session_id="async-demo")
        if d.verdict != Verdict.ALLOW:
            raise GuardBlocked(d, tool_name)
        return await fn(args)

    doc_text = await fetch_doc("https://docs.example.org/release")
    out_decision = await aguard.ascan_output(doc_text, session_id="async-demo")
    print("Async output decision:", out_decision.verdict.value)


if __name__ == "__main__":
    asyncio.run(async_agent_flow_demo())
