"""Untrusted-content InputScanner with overlapping chunking, structured scanning, and plugins."""

from __future__ import annotations

from agentguard.config import GuardConfig
from agentguard.decisions import Decision, Verdict
from agentguard.scanners.base import ScannerPlugin
from agentguard.scanners.rules import MAX_SNIPPET_LEN, RuleEngine, RuleMatch
from agentguard.scanners.structured import extract_structured_segments


class InputScanner:
    """Scans untrusted text (web pages, emails, PDFs, tool outputs) for prompt injection."""

    def __init__(
        self,
        config: GuardConfig | None = None,
        rule_engine: RuleEngine | None = None,
        plugins: list[ScannerPlugin] | None = None,
    ) -> None:
        self.config = config or GuardConfig()
        self.rule_engine = rule_engine or RuleEngine(
            rules_path=self.config.rules_path,
            extra_rules_paths=self.config.extra_rules_paths,
        )
        self.plugins: list[ScannerPlugin] = list(plugins or [])

    def register_plugin(self, plugin: ScannerPlugin) -> None:
        """Register an additional ScannerPlugin without modifying core code."""
        self.plugins.append(plugin)

    def _iter_chunks(self, text: str) -> list[str]:
        chunk_size = self.config.chunk_size
        overlap = self.config.chunk_overlap
        if len(text) <= chunk_size:
            return [text]
        step = max(1, chunk_size - overlap)
        chunks: list[str] = []
        pos = 0
        while pos < len(text):
            chunks.append(text[pos : pos + chunk_size])
            if pos + chunk_size >= len(text):
                break
            pos += step
        return chunks

    def scan(self, text: str, source: str = "unknown") -> Decision:
        """Scan untrusted text with chunking, size limits, structured extraction, and plugins."""
        if not text or not text.strip():
            return Decision(
                verdict=Verdict.ALLOW,
                risk_score=0,
                triggered_rules=[],
                explanation="Empty or whitespace-only input.",
                layer="rules",
                metadata={"source": source, "matched_snippets": []},
            )

        oversize = len(text) > self.config.max_input_chars
        if oversize:
            half = self.config.max_input_chars // 2
            bounded_segments = [text[:half], text[-half:]]
        else:
            bounded_segments = [text]

        chunks: list[str] = []
        for seg in bounded_segments:
            chunks.extend(self._iter_chunks(seg))

        structured_segments = extract_structured_segments("\n".join(bounded_segments))
        structured_scanned = bool(structured_segments)

        all_matches: list[RuleMatch] = []
        seen_rule_ids: set[str] = set()
        seen_pairs: set[tuple[str, str]] = set()
        educational_flags: list[bool] = []

        for unit in [*chunks, *structured_segments]:
            unit_matches, unit_edu = self.rule_engine.evaluate(unit)
            if unit_matches:
                educational_flags.append(unit_edu)
            for m in unit_matches:
                pair = (m.rule_id, m.snippet)
                if pair not in seen_pairs:
                    seen_pairs.add(pair)
                if m.rule_id not in seen_rule_ids:
                    seen_rule_ids.add(m.rule_id)
                    all_matches.append(m)

        decisions: list[Decision] = []
        if all_matches:
            educational = bool(educational_flags) and all(educational_flags)
            risk_score = self._compute_risk(all_matches, educational=educational)
            if risk_score >= self.config.block_threshold:
                verdict = Verdict.BLOCK
            elif risk_score >= self.config.allow_threshold:
                verdict = Verdict.NEEDS_APPROVAL
            else:
                verdict = Verdict.ALLOW

            snippets = [m.snippet[:MAX_SNIPPET_LEN] for m in all_matches[:10]]
            rule_ids = [m.rule_id for m in all_matches]
            categories = sorted({m.category for m in all_matches})
            descriptions = "; ".join(dict.fromkeys(m.description for m in all_matches))
            if educational:
                descriptions = (
                    "Quoted injection phrase in educational/security framing (routed for review): "
                    + descriptions
                )

            decisions.append(
                Decision(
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
                        "chunks_scanned": len(chunks),
                        "structured_content_scanned": structured_scanned,
                    },
                )
            )
        else:
            decisions.append(
                Decision(
                    verdict=Verdict.ALLOW,
                    risk_score=0,
                    triggered_rules=[],
                    explanation="No suspicious patterns detected by rules layer.",
                    layer="rules",
                    metadata={
                        "source": source,
                        "matched_snippets": [],
                        "chunks_scanned": len(chunks),
                        "structured_content_scanned": structured_scanned,
                    },
                )
            )

        if oversize:
            decisions.append(
                Decision(
                    verdict=Verdict.NEEDS_APPROVAL,
                    risk_score=65,
                    triggered_rules=["input_max_size_exceeded"],
                    explanation=(
                        f"Input length ({len(text)} chars) exceeds max_input_chars "
                        f"({self.config.max_input_chars}); flagged for review."
                    ),
                    layer="rules",
                    metadata={
                        "input_chars": len(text),
                        "max_input_chars": self.config.max_input_chars,
                    },
                )
            )

        for plugin in self.plugins:
            plugin_dec = plugin.scan("\n".join(bounded_segments), source=source)
            if plugin_dec is not None:
                decisions.append(plugin_dec)

        return Decision.merge(*decisions) if len(decisions) > 1 else decisions[0]

    @staticmethod
    def _compute_risk(matches: list[RuleMatch], educational: bool = False) -> int:
        severities = sorted((m.severity for m in matches), reverse=True)
        raw_score = severities[0] * 9 + sum(s * 4 for s in severities[1:])
        capped = min(100, raw_score)
        if educational:
            return min(capped, 45)
        return capped
