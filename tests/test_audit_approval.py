"""Tests for AuditBackend implementations, redaction, and ApprovalHandlers."""

from agentguard.approval import AutoDenyHandler, CLIApprovalHandler
from agentguard.audit import (
    MAX_PREVIEW_LEN,
    AuditEventRecord,
    InMemoryAuditBackend,
    SQLiteAuditBackend,
    prepare_audit_payload,
)
from agentguard.decisions import Decision, Verdict


def test_prepare_audit_payload_redacts_and_hashes() -> None:
    secret_key = "ghp_1234567890abcdefghijklmnopqr"
    raw = {
        "to": "alice@company.com",
        "token": secret_key,
        "aadhaar": "2345 6789 0123",
        "notes": "X" * 400,
    }
    digest, preview = prepare_audit_payload(raw)
    assert len(digest) == 64
    assert len(preview) <= MAX_PREVIEW_LEN
    assert secret_key not in preview
    assert "alice@company.com" not in preview
    assert "2345 6789 0123" not in preview
    assert "[REDACTED:" in preview


def test_inmemory_and_sqlite_audit_backends_never_store_raw_secrets(tmp_path) -> None:
    db_file = tmp_path / "audit.db"
    backends = [InMemoryAuditBackend(), SQLiteAuditBackend(db_file)]
    raw_secret = "AKIAIOSFODNN7EXAMPLE"
    raw_password = "SuperSecretPassword99"

    for backend in backends:
        digest, preview = prepare_audit_payload({"aws": raw_secret, "password": raw_password})
        ev1 = AuditEventRecord(
            session_id="s1",
            event_type="tool_call",
            tool_name="send_email",
            args_hash=digest,
            redacted_preview=f"{preview} {raw_secret}",  # intentionally dirty to test backend sanitization
            verdict=Verdict.BLOCK,
            risk_score=90,
            triggered_rules=["policy_sensitive_data_egress"],
            explanation=f"Blocked secret {raw_secret}",
            layer="policy",
        )
        ev2 = AuditEventRecord(
            session_id="s1",
            event_type="input_scan",
            source="web",
            args_hash="0" * 64,
            redacted_preview="Hello world",
            verdict=Verdict.ALLOW,
            risk_score=0,
            triggered_rules=[],
            explanation="Clean",
            layer="rules",
        )
        id1 = backend.record(ev1)
        id2 = backend.record(ev2)
        assert id1 != id2

        recent = backend.recent(10)
        assert len(recent) == 2
        assert recent[0].verdict == Verdict.ALLOW
        assert raw_secret not in recent[1].redacted_preview
        assert raw_secret not in recent[1].explanation
        assert raw_password not in recent[1].redacted_preview

        stats = backend.stats()
        assert stats["total"] == 2
        assert stats["blocked_count"] == 1
        assert stats["allow_count"] == 1
        assert stats["avg_risk"] == 45.0

        filtered = backend.query({"verdict": "BLOCK", "tool_name": "send_email"})
        assert len(filtered) == 1
        assert filtered[0].tool_name == "send_email"

    # Close sqlite and verify raw secret never landed in the sqlite file bytes
    backends[1].close()
    raw_bytes = db_file.read_bytes()
    assert raw_secret.encode() not in raw_bytes
    assert raw_password.encode() not in raw_bytes


def test_approval_handlers() -> None:
    decision = Decision(
        verdict=Verdict.NEEDS_APPROVAL,
        risk_score=60,
        triggered_rules=["policy_approval_above"],
        explanation="Amount exceeds threshold",
        layer="policy",
    )
    assert AutoDenyHandler().request(decision, "make_payment", '{"amount": 1000}') is False

    cli_yes = CLIApprovalHandler(input_fn=lambda _p: "y", output_fn=lambda _m: None)
    assert cli_yes.request(decision, "make_payment", '{"amount": 1000}') is True

    cli_no = CLIApprovalHandler(input_fn=lambda _p: "n", output_fn=lambda _m: None)
    assert cli_no.request(decision, "make_payment", '{"amount": 1000}') is False

    def raise_eof(_p: str) -> str:
        raise EOFError

    cli_eof = CLIApprovalHandler(input_fn=raise_eof, output_fn=lambda _m: None)
    assert cli_eof.request(decision, "make_payment", '{"amount": 1000}') is False
