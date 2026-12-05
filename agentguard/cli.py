"""Command-line interface for AgentGuard (scan-input, scan-output, check-tool, check-llm, validate-policy, bench)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from agentguard import AutonomousGuardedAgent, Guard, GuardConfig, Verdict
from agentguard.policy import PolicyEngine, PolicyValidationError

EXIT_ALLOW = 0
EXIT_ERROR = 1
EXIT_NEEDS_APPROVAL = 2
EXIT_BLOCK = 3


def _verdict_exit_code(verdict: Verdict) -> int:
    if verdict == Verdict.BLOCK:
        return EXIT_BLOCK
    if verdict == Verdict.NEEDS_APPROVAL:
        return EXIT_NEEDS_APPROVAL
    return EXIT_ALLOW


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="agentguard",
        description="AgentGuard CLI — defensive guardrail scanner for AI agents and tools.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_in = sub.add_parser("scan-input", help="Scan untrusted input text for prompt injection.")
    p_in.add_argument("text", help="Text to scan (use '-' to read from stdin).")
    p_in.add_argument("--source", default="cli", help="Input source label.")
    p_in.add_argument("--session-id", default="cli", help="Session ID for multi-turn tracking.")

    p_out = sub.add_parser("scan-output", help="Scan agent response text for secret/prompt leaks.")
    p_out.add_argument("text", help="Output text to scan (use '-' to read from stdin).")
    p_out.add_argument("--session-id", default="cli", help="Session ID.")
    p_out.add_argument("--canary", action="append", default=[], help="System prompt canary snippet.")

    p_tool = sub.add_parser("check-tool", help="Check a tool call against a YAML policy.")
    p_tool.add_argument("tool_name", help="Tool name (e.g., send_email, run_sql).")
    p_tool.add_argument("--args", default="{}", help="JSON object of tool arguments.")
    p_tool.add_argument("--policy", default="examples/policies.yaml", help="Path to policy YAML.")

    sub.add_parser("check-llm", help="Check local Ollama connectivity and model readiness.")

    p_val = sub.add_parser("validate-policy", help="Validate a YAML policy file.")
    p_val.add_argument("policy_file", help="Path to policy YAML file.")

    p_bench = sub.add_parser("bench", help="Run detection benchmark on bench/dataset.json.")
    p_bench.add_argument("--no-ollama", action="store_true", help="Skip probing local Ollama.")

    p_agent = sub.add_parser("run-agent", help="Run the autonomous self-deciding guarded agent on a goal.")
    p_agent.add_argument("goal", help="Natural-language goal for the agent (use '-' to read from stdin).")
    p_agent.add_argument(
        "--autonomy",
        choices=["strict", "balanced", "autonomous_low_risk"],
        default="balanced",
        help="Autonomy policy level.",
    )
    p_agent.add_argument(
        "--mode",
        choices=["auto", "ollama", "deterministic"],
        default="auto",
        help="Planner backend mode.",
    )
    p_agent.add_argument("--session-id", default="cli-agent", help="Session ID for tracking.")
    p_agent.add_argument("--policy", default="examples/policies.yaml", help="Path to policy YAML.")

    ns = parser.parse_args(argv)
    cfg = GuardConfig.load()

    if ns.command == "scan-input":
        text = sys.stdin.read() if ns.text == "-" else ns.text
        decision = Guard(config=cfg).scan_input(text, source=ns.source, session_id=ns.session_id)
        print(decision.model_dump_json(indent=2))
        return _verdict_exit_code(decision.verdict)

    if ns.command == "scan-output":
        text = sys.stdin.read() if ns.text == "-" else ns.text
        decision = Guard(config=cfg).scan_output(
            text,
            session_id=ns.session_id,
            system_prompt_snippets=ns.canary or None,
        )
        print(decision.model_dump_json(indent=2))
        return _verdict_exit_code(decision.verdict)

    if ns.command == "check-tool":
        try:
            args_dict = json.loads(ns.args)
            if not isinstance(args_dict, dict):
                raise ValueError("--args must decode to a JSON object")
        except Exception as exc:
            print(json.dumps({"error": str(exc)}), file=sys.stderr)
            return EXIT_ERROR
        policy_path = ns.policy if Path(ns.policy).exists() else None
        decision = Guard(config=cfg, policies=policy_path).check_tool_call(ns.tool_name, args_dict)
        print(decision.model_dump_json(indent=2))
        return _verdict_exit_code(decision.verdict)

    if ns.command == "check-llm":
        status = Guard(config=cfg).check_llm_ready()
        print(json.dumps(status, indent=2))
        return EXIT_ALLOW if status.get("ready") else EXIT_NEEDS_APPROVAL

    if ns.command == "validate-policy":
        try:
            engine = PolicyEngine(ns.policy_file)
            print(
                json.dumps(
                    {"valid": True, "tools": sorted(engine.policy_set.tools.keys())},
                    indent=2,
                )
            )
            return EXIT_ALLOW
        except (FileNotFoundError, PolicyValidationError, ValueError) as exc:
            print(json.dumps({"valid": False, "error": str(exc)}), file=sys.stderr)
            return EXIT_ERROR

    if ns.command == "bench":
        from bench.bench import run_benchmark

        summary = run_benchmark(include_ollama=not ns.no_ollama)
        print(json.dumps(summary["rules"], indent=2))
        return EXIT_ALLOW

    if ns.command == "run-agent":
        goal_text = sys.stdin.read() if ns.goal == "-" else ns.goal
        policy_path = ns.policy if Path(ns.policy).exists() else None
        guard = Guard(config=cfg, policies=policy_path)
        agent = AutonomousGuardedAgent(
            guard=guard,
            mode=ns.mode,
            autonomy_level=ns.autonomy,
        )
        result = agent.run(goal_text, session_id=ns.session_id)
        print(result.model_dump_json(indent=2))
        return _verdict_exit_code(result.overall_verdict)

    return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
