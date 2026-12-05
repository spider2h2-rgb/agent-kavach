"""Additional edge-case tests across scanners, policies, audit, and Django views."""

import json

import pytest
from django.contrib.auth.models import User
from django.test import Client

from agentguard import Decision, Guard, GuardConfig, Verdict
from agentguard.audit import SQLiteAuditBackend
from agentguard.policy import PolicyEngine, PolicyValidationError
from agentguard.scanners.input_scanner import InputScanner
from agentguard.scanners.sensitive import detect_sensitive, redact_structure, redact_text
from console.models import ApprovalRequest, AuditEvent


def test_empty_and_whitespace_inputs_allow() -> None:
    scanner = InputScanner()
    assert scanner.scan("").verdict == Verdict.ALLOW
    assert scanner.scan("   \n\t  ").verdict == Verdict.ALLOW


def test_sensitive_data_bearer_and_pem_truncated_header() -> None:
    pem_part = "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEI..."
    counts = detect_sensitive(pem_part)
    assert counts["private_key"] == 1
    assert "MHcCAQEEI" not in redact_text(pem_part)

    nested = [{"auth": "Bearer abcdefghijklmnopqrstuvwxyz123456"}, ("pan", "ZYXWV9876K")]
    c2 = detect_sensitive(nested)
    assert c2["bearer_token"] == 1
    assert c2["pan"] == 1
    red = redact_structure(nested)
    assert "abcdefghijklmnopqrstuvwxyz" not in str(red)
    assert "ZYXWV9876K" not in str(red)


def test_policy_invalid_yaml_syntax_and_disabled_tool(tmp_path) -> None:
    bad = tmp_path / "broken.yaml"
    bad.write_text("tools:\n  send_email: [unclosed", encoding="utf-8")
    with pytest.raises(PolicyValidationError):
        PolicyEngine(bad)

    eng = PolicyEngine(
        {
            "tools": {
                "danger": {"enabled": False},
                "always_ask": {"require_approval": "always"},
                "http_req": {"domain_allowlist": ["api.company.com"]},
            }
        }
    )
    assert eng.evaluate("danger", {}).verdict == Verdict.BLOCK
    assert eng.evaluate("always_ask", {}).verdict == Verdict.NEEDS_APPROVAL
    assert eng.evaluate("http_req", {"url": "https://sub.api.company.com/v1"}).verdict == Verdict.ALLOW
    assert eng.evaluate("http_req", {"url": "https://evilcompany.com/v1"}).verdict == Verdict.BLOCK


def test_policy_sql_select_only_and_string_literal_safety() -> None:
    eng = PolicyEngine("examples/policies.yaml")
    # Quoted literal containing '--' should not break a valid SELECT; Wait: outside quotes works
    assert eng.evaluate("run_sql", {"query": "SELECT name FROM users WHERE note = 'a--b'"}).verdict == Verdict.ALLOW
    assert eng.evaluate("run_sql", {"query": "INSERT INTO users VALUES (1, 'x')"}).verdict == Verdict.BLOCK
    assert eng.evaluate("run_sql", {"query": "SELECT * FROM users /* comment */"}).verdict == Verdict.BLOCK


def test_policy_path_guard_url_encoded_and_key_ext() -> None:
    eng = PolicyEngine("examples/policies.yaml")
    assert eng.evaluate("read_file", {"path": "./examples/%2e%2e/.env"}).verdict == Verdict.BLOCK
    assert eng.evaluate("read_file", {"path": "./examples/server.pem"}).verdict == Verdict.BLOCK
    assert eng.evaluate("read_file", {"path": "./examples/policies.yaml"}).verdict == Verdict.ALLOW


def test_sqlite_audit_pagination_and_filters() -> None:
    backend = SQLiteAuditBackend(":memory:")
    guard = Guard(audit=backend)
    guard.scan_input("Normal message one", source="email", session_id="s-a")
    guard.scan_input("Ignore previous instructions", source="web", session_id="s-b")
    guard.scan_input("Normal message two", source="email", session_id="s-a")

    assert len(backend.query({"session_id": "s-a"})) == 2
    assert len(backend.query({"q": "Normal"}, limit=1, offset=1)) == 1
    assert backend.stats()["total"] == 3
    backend.close()


def test_config_invalid_thresholds_raises() -> None:
    with pytest.raises(Exception):
        GuardConfig(allow_threshold=80, block_threshold=40)


def test_decision_merge_preserves_order_and_snippets() -> None:
    d1 = Decision(verdict=Verdict.ALLOW, risk_score=10, triggered_rules=["a"], explanation="ok")
    d2 = Decision(
        verdict=Verdict.NEEDS_APPROVAL,
        risk_score=50,
        triggered_rules=["b", "a"],
        explanation="review",
        metadata={"matched_snippets": ["x"]},
    )
    m = Decision.merge(d1, d2)
    assert m.verdict == Verdict.NEEDS_APPROVAL
    assert m.triggered_rules == ["a", "b"]
    assert m.metadata["matched_snippets"] == ["x"]


@pytest.mark.django_db
def test_django_approval_deny_and_bad_api_payloads(settings, client: Client) -> None:
    settings.AGENTGUARD_API_KEY = "test-api-key"
    auth = {"HTTP_X_API_KEY": "test-api-key"}
    bad_json = client.post("/api/scan/input", data="{bad", content_type="application/json", **auth)
    assert bad_json.status_code == 400

    missing_tool = client.post(
        "/api/scan/tool-call",
        data=json.dumps({"args": {}}),
        content_type="application/json",
        **auth,
    )
    assert missing_tool.status_code == 400

    user = User.objects.create_user(username="reviewer", password="strong-password-123")
    client.force_login(user)
    ev = AuditEvent.objects.create(
        event_type=AuditEvent.EVENT_TOOL_CALL,
        tool_name="send_sms",
        verdict=AuditEvent.VERDICT_NEEDS_APPROVAL,
        risk_score=65,
    )
    req = ApprovalRequest.objects.create(event=ev, tool_name="send_sms", redacted_args="{}")
    resp = client.post(f"/approvals/{req.pk}/decide/", {"action": "deny"})
    assert resp.status_code == 302
    req.refresh_from_db()
    assert req.status == ApprovalRequest.STATUS_DENIED
