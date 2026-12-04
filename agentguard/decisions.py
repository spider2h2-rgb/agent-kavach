"""Decision and verdict models for AgentGuard."""

from __future__ import annotations

from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field

Layer = Literal["rules", "llm", "policy", "failsafe"]


class Verdict(str, Enum):
    """Guardrail verdict ordered from least to most severe."""

    ALLOW = "ALLOW"
    NEEDS_APPROVAL = "NEEDS_APPROVAL"
    BLOCK = "BLOCK"


_VERDICT_SEVERITY: dict[Verdict, int] = {
    Verdict.ALLOW: 0,
    Verdict.NEEDS_APPROVAL: 1,
    Verdict.BLOCK: 2,
}


class Decision(BaseModel):
    """Structured result returned by every AgentGuard scanner and policy check."""

    verdict: Verdict
    risk_score: int = Field(ge=0, le=100)
    triggered_rules: list[str] = Field(default_factory=list)
    explanation: str = ""
    layer: Layer = "rules"
    metadata: dict[str, Any] = Field(default_factory=dict)

    @property
    def severity_rank(self) -> int:
        """Return integer severity rank for verdict comparison."""
        return _VERDICT_SEVERITY[self.verdict]

    @classmethod
    def merge(cls, *decisions: Decision) -> Decision:
        """Merge multiple decisions into one using most severe verdict and max risk."""
        if not decisions:
            raise ValueError("Decision.merge requires at least one Decision")

        ordered = sorted(
            decisions,
            key=lambda d: (_VERDICT_SEVERITY[d.verdict], d.risk_score),
            reverse=True,
        )
        primary = ordered[0]

        merged_rules: list[str] = []
        seen_rules: set[str] = set()
        explanations: list[str] = []
        merged_metadata: dict[str, Any] = {}
        combined_snippets: list[Any] = []

        for decision in decisions:
            for rule_id in decision.triggered_rules:
                if rule_id not in seen_rules:
                    seen_rules.add(rule_id)
                    merged_rules.append(rule_id)

            text = decision.explanation.strip()
            if text and text not in explanations:
                explanations.append(text)

            for key, value in decision.metadata.items():
                if key == "matched_snippets" and isinstance(value, list):
                    for snippet in value:
                        if snippet not in combined_snippets:
                            combined_snippets.append(snippet)
                elif key not in merged_metadata:
                    merged_metadata[key] = value
                elif isinstance(merged_metadata[key], dict) and isinstance(value, dict):
                    merged_metadata[key] = {**merged_metadata[key], **value}
                else:
                    merged_metadata[key] = value

        if combined_snippets:
            merged_metadata["matched_snippets"] = combined_snippets

        return cls(
            verdict=primary.verdict,
            risk_score=max(d.risk_score for d in decisions),
            triggered_rules=merged_rules,
            explanation="; ".join(explanations),
            layer=primary.layer,
            metadata=merged_metadata,
        )
