"""Tests for Decision, Verdict, and GuardConfig."""

import pytest

from agentguard.config import GuardConfig
from agentguard.decisions import Decision, Verdict


def test_decision_merge_severity_and_risk() -> None:
    d_allow = Decision(
        verdict=Verdict.ALLOW,
        risk_score=10,
        triggered_rules=["r1"],
        explanation="looks fine",
        layer="rules",
        metadata={"matched_snippets": ["snip1"]},
    )
    d_approval = Decision(
        verdict=Verdict.NEEDS_APPROVAL,
        risk_score=55,
        triggered_rules=["r2", "r1"],
        explanation="uncertain intent",
        layer="llm",
        metadata={"matched_snippets": ["snip2"], "model": "llama3.2:3b"},
    )
    d_block = Decision(
        verdict=Verdict.BLOCK,
        risk_score=85,
        triggered_rules=["r3"],
        explanation="explicit override",
        layer="policy",
        metadata={"matched_snippets": ["snip3"]},
    )

    merged = Decision.merge(d_allow, d_approval, d_block)
    assert merged.verdict == Verdict.BLOCK
    assert merged.risk_score == 85
    assert merged.triggered_rules == ["r1", "r2", "r3"]
    assert merged.layer == "policy"
    assert "looks fine" in merged.explanation
    assert "explicit override" in merged.explanation
    assert merged.metadata["matched_snippets"] == ["snip1", "snip2", "snip3"]
    assert merged.metadata["model"] == "llama3.2:3b"


def test_decision_merge_empty_raises() -> None:
    with pytest.raises(ValueError):
        Decision.merge()


def test_decision_risk_bounds() -> None:
    with pytest.raises(Exception):
        Decision(verdict=Verdict.ALLOW, risk_score=101)
    with pytest.raises(Exception):
        Decision(verdict=Verdict.ALLOW, risk_score=-1)


def test_config_load_yaml_and_env(tmp_path, monkeypatch) -> None:
    cfg_file = tmp_path / "guard.yaml"
    cfg_file.write_text(
        "allow_threshold: 25\nblock_threshold: 75\nollama_model: qwen2.5:7b\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("AGENTGUARD_MODEL", "llama-guard3:1b")
    monkeypatch.setenv("AGENTGUARD_OLLAMA_ENABLED", "true")

    cfg = GuardConfig.load(cfg_file)
    assert cfg.allow_threshold == 25
    assert cfg.block_threshold == 75
    assert cfg.ollama_model == "llama-guard3:1b"
    assert cfg.ollama_enabled is True
