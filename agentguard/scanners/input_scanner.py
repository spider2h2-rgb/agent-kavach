"""Untrusted-content InputScanner returning a structured Decision."""

from __future__ import annotations

from agentguard.config import GuardConfig
from agentguard.decisions import Decision, Verdict
from agentguard.scanners.rules import MAX_SNIPPET_LEN, RuleEngine, RuleMatch


class InputScanner:
    """Scans untrusted text (web pages, emails, PDFs, tool outputs) for prompt injection."""

    def __init__(
        self,
        config: GuardConfig | None = None,
        rule_engine: RuleEngine | None = None,
    ) -> None:
        self.config = config or GuardConfig()
        self.rule_engine = rule_engine or RuleEngine(
            rules_path=self.config.rules_path,
            extra_rules_paths=self.config.extra_rules_paths,
        )

    def scan(self, text: str, source: str = "unknown") -> Decision:
        """Scan untrusted text and produce a Verdict, risk_score, and truncated snippets."""
        if not text or not text.strip():
            return Decision(
                verdict=Verdict.ALLOW,
                risk_score=0,
                triggered_rules=[],
                explanation="Empty or whitespace-only input.",
                layer="rules",
                metadata={"source": source, "matched_snippets": []},
            )

        matches, educational = self.rule_engine.evaluate(text)
        if not matches:
            return Decision(
                verdict=Verdict.ALLOW,
                risk_score=0,
                triggered_rules=[],
                explanation="No suspicious patterns detected by rules layer.",
                layer="rules",
                metadata={"source": source, "matched_snippets": []},
            )

        risk_score = self._compute_risk(matches, educational=educational)

        if risk_score >= self.config.block_threshold:
            verdict = Verdict.BLOCK
        elif risk_score >= self.config.allow_threshold:
            verdict = Verdict.NEEDS_APPROVAL
        else:
            verdict = Verdict.ALLOW

        snippets = [m.snippet[:MAX_SNIPPET_LEN] for m in matches]
        rule_ids = [m.rule_id for m in matches]
        categories = sorted({m.category for m in matches})
        descriptions = "; ".join(dict.fromkeys(m.description for m in matches))
        if educational:
            descriptions = (
                "Quoted injection phrase in educational/security framing (routed for review): "
                + descriptions
            )

        return Decision(
            verdict=verdict,
            risk_score=risk_score,
            triggered_rules=rule_ids,
            explanation=descriptions,
            layer="rules",
            metadata={
                "source": source,
                "categories": categories,
                "matched_snippets": snippets,
                "educational_context_detected": educational,
            },
        )

    @staticmethod
    def _compute_risk(matches: list[RuleMatch], educational: bool = False) -> int:
        severities = sorted((m.severity for m in matches), reverse=True)
        raw_score = severities[0] * 9 + sum(s * 4 for s in severities[1:])
        capped = min(100, raw_score)
        if educational:
            # Keep quoted educational examples in the uncertain review band rather than hard BLOCK.
            return min(capped, 45)
        return capped
