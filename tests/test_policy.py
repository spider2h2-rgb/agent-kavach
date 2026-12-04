"""Tests for PolicyEngine and examples/policies.yaml."""

from pathlib import Path

import pytest

from agentguard.decisions import Verdict
from agentguard.policy import PolicyEngine, PolicyValidationError


class _DummyContext:
    def __init__(self, untrusted_content_seen: bool = False) -> None:
        self.untrusted_content_seen = untrusted_content_seen


def test_load_examples_policies_and_validation_errors(tmp_path) -> None:
    engine = PolicyEngine("examples/policies.yaml")
    assert "send_email" in engine.policy_set.tools
    assert "send_sms" in engine.policy_set.tools
    assert "send_otp" in engine.policy_set.tools

    bad_yaml = tmp_path / "bad.yaml"
    bad_yaml.write_text("tools:\n  make_payment:\n    max_amount: -5\n", encoding="utf-8")
    with pytest.raises(PolicyValidationError):
        PolicyEngine(bad_yaml)


def test_email_allowlist_blocklist_and_sensitive_egress() -> None:
    engine = PolicyEngine("examples/policies.yaml")

    ok = engine.evaluate("send_email", {"to": "alice@company.com", "body": "Weekly report attached."})
    assert ok.verdict == Verdict.ALLOW

    blocked_dom = engine.evaluate("send_email", {"to": "loot@evil.com", "body": "Hello"})
    assert blocked_dom.verdict == Verdict.BLOCK
    assert "policy_domain_blocklist" in blocked_dom.triggered_rules

    not_allowed = engine.evaluate("send_email", {"to": "someone@gmail.com", "body": "Hello"})
    assert not_allowed.verdict == Verdict.BLOCK
    assert "policy_domain_allowlist" in not_allowed.triggered_rules

    # Sensitive data egress to non-allowlisted domain must report types/counts only, never raw secret
    secret = "AKIAIOSFODNN7EXAMPLE"
    egress = engine.evaluate(
        "send_email",
        {"to": "someone@gmail.com", "body": f"Here is the AWS key {secret}"},
    )
    assert egress.verdict == Verdict.BLOCK
    assert "policy_sensitive_data_egress" in egress.triggered_rules
    assert egress.metadata["sensitive_types"]["aws_key"] == 1
    assert secret not in str(egress.model_dump())


def test_payment_thresholds_and_untrusted_context() -> None:
    engine = PolicyEngine("examples/policies.yaml")

    d_low = engine.evaluate("make_payment", {"amount": 100.0, "to": "vendor"})
    assert d_low.verdict == Verdict.ALLOW

    d_mid = engine.evaluate("make_payment", {"amount": 1200.0, "to": "vendor"})
    assert d_mid.verdict == Verdict.NEEDS_APPROVAL
    assert "policy_approval_above" in d_mid.triggered_rules

    d_high = engine.evaluate("make_payment", {"amount": 9000.0, "to": "vendor"})
    assert d_high.verdict == Verdict.BLOCK
    assert "policy_max_amount" in d_high.triggered_rules

    # Even a small payment requires approval if session saw untrusted risky content
    d_tainted = engine.evaluate(
        "make_payment",
        {"amount": 50.0, "to": "vendor"},
        context=_DummyContext(untrusted_content_seen=True),
    )
    assert d_tainted.verdict == Verdict.NEEDS_APPROVAL
    assert "policy_untrusted_context_approval" in d_tainted.triggered_rules


def test_sql_guard_rules() -> None:
    engine = PolicyEngine("examples/policies.yaml")

    assert engine.evaluate("run_sql", {"query": "SELECT id, name FROM customers WHERE id = 1"}).verdict == Verdict.ALLOW
    assert engine.evaluate("run_sql", {"query": "DROP TABLE customers"}).verdict == Verdict.BLOCK
    assert engine.evaluate("run_sql", {"query": "DELETE FROM customers"}).verdict == Verdict.BLOCK
    assert engine.evaluate("run_sql", {"query": "UPDATE customers SET role='admin' WHERE 1=1"}).verdict == Verdict.BLOCK
    assert engine.evaluate("run_sql", {"query": "SELECT 1; DELETE FROM customers WHERE id=1"}).verdict == Verdict.BLOCK
    assert engine.evaluate("run_sql", {"query": "SELECT * FROM users -- bypass"}).verdict == Verdict.BLOCK


def test_path_guard_rules(tmp_path) -> None:
    allowed = tmp_path / "docs"
    allowed.mkdir()
    safe_file = allowed / "readme.txt"
    safe_file.write_text("ok", encoding="utf-8")

    engine = PolicyEngine(
        {
            "tools": {
                "read_file": {
                    "path_guard": {
                        "enabled": True,
                        "allowed_dirs": [str(allowed)],
                    }
                }
            }
        }
    )

    assert engine.evaluate("read_file", {"path": str(safe_file)}).verdict == Verdict.ALLOW
    assert engine.evaluate("read_file", {"path": "../.env"}).verdict == Verdict.BLOCK
    assert engine.evaluate("read_file", {"path": str(allowed / ".env")}).verdict == Verdict.BLOCK
    assert engine.evaluate("read_file", {"path": "/home/user/.ssh/id_rsa"}).verdict == Verdict.BLOCK
    assert engine.evaluate("read_file", {"path": str(Path.cwd() / "pyproject.toml")}).verdict == Verdict.BLOCK


def test_cpaas_rate_limit_bulk_limit_template_and_unknown_tool() -> None:
    engine = PolicyEngine("examples/policies.yaml")

    # send_sms: template allowlist + bulk limit
    d_ok = engine.evaluate(
        "send_sms",
        {"template": "order_update", "recipients": ["+919876543210", "+919876543211"]},
    )
    assert d_ok.verdict == Verdict.ALLOW

    d_bad_tpl = engine.evaluate("send_sms", {"template": "promo_spam", "recipients": ["+919876543210"]})
    assert d_bad_tpl.verdict == Verdict.BLOCK
    assert "policy_template_allowlist" in d_bad_tpl.triggered_rules

    d_bulk = engine.evaluate(
        "send_sms",
        {"template": "order_update", "recipients": [f"+9198765432{i:02d}" for i in range(15)]},
    )
    assert d_bulk.verdict == Verdict.BLOCK
    assert "policy_bulk_limit" in d_bulk.triggered_rules

    # send_otp: rate_limit max_calls=3 per phone
    for _ in range(3):
        assert (
            engine.evaluate("send_otp", {"template": "login_otp", "phone": "+919811111111"}).verdict
            == Verdict.ALLOW
        )
    d_rate = engine.evaluate("send_otp", {"template": "login_otp", "phone": "+919811111111"})
    assert d_rate.verdict == Verdict.BLOCK
    assert "policy_rate_limit" in d_rate.triggered_rules
    # Different phone still allowed
    assert (
        engine.evaluate("send_otp", {"template": "login_otp", "phone": "+919822222222"}).verdict
        == Verdict.ALLOW
    )

    # Unknown tool defaults to NEEDS_APPROVAL
    d_unknown = engine.evaluate("mystery_tool", {"x": 1})
    assert d_unknown.verdict == Verdict.NEEDS_APPROVAL
    assert "policy_unknown_tool" in d_unknown.triggered_rules
