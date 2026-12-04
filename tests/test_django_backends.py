"""Tests for DjangoAuditBackend and DjangoApprovalHandler."""

import threading
import time

import pytest
from django.db import OperationalError
from django.utils import timezone

from agentguard.audit import AuditEventRecord, prepare_audit_payload
from agentguard.decisions import Decision, Verdict
from console.approval_backend import DjangoApprovalHandler
from console.audit_backend import DjangoAuditBackend
from console.models import ApprovalRequest, AuditEvent


@pytest.mark.django_db
def test_django_audit_backend_record_query_stats_and_redaction() -> None:
    backend = DjangoAuditBackend()
    raw_secret = "ghp_secretTokenValue1234567890abcd"
    digest, preview = prepare_audit_payload({"token": raw_secret, "to": "ops@company.com"})

    ev_id = backend.record(
        AuditEventRecord(
            session_id="dj-1",
            event_type="tool_call",
            tool_name="send_email",
            args_hash=digest,
            redacted_preview=f"{preview} {raw_secret}",
            verdict=Verdict.BLOCK,
            risk_score=90,
            triggered_rules=["policy_sensitive_data_egress"],
            explanation=f"Blocked secret {raw_secret}",
            layer="policy",
        )
    )
    assert isinstance(ev_id, int)
    row = AuditEvent.objects.get(pk=ev_id)
    assert raw_secret not in row.redacted_preview
    assert raw_secret not in row.explanation
    assert "ops@company.com" not in row.redacted_preview

    backend.record(
        AuditEventRecord(
            session_id="dj-1",
            event_type="input_scan",
            source="web",
            args_hash="0" * 64,
            redacted_preview="Clean page",
            verdict=Verdict.ALLOW,
            risk_score=0,
            triggered_rules=[],
            explanation="Clean",
            layer="rules",
        )
    )

    stats = backend.stats()
    assert stats["total"] == 2
    assert stats["blocked_count"] == 1
    assert stats["allow_count"] == 1
    assert stats["top_rules"][0]["rule"] == "policy_sensitive_data_egress"

    queried = backend.query({"verdict": "BLOCK", "tool_name": "send_email"})
    assert len(queried) == 1
    assert queried[0].id == ev_id


@pytest.mark.django_db(transaction=True)
def test_django_approval_handler_approve_deny_and_expire() -> None:
    decision = Decision(
        verdict=Verdict.NEEDS_APPROVAL,
        risk_score=60,
        triggered_rules=["policy_approval_above"],
        explanation="Amount 1200 > 500",
        layer="policy",
    )

    # 1. Timeout -> expired -> returns False
    handler_timeout = DjangoApprovalHandler(timeout=0.2, poll_interval=0.05)
    assert handler_timeout.request(decision, "make_payment", '{"amount": 1200}') is False
    req_expired = ApprovalRequest.objects.first()
    assert req_expired is not None
    assert req_expired.status == ApprovalRequest.STATUS_EXPIRED

    # 2. Approve in background thread
    def approve_latest() -> None:
        for _ in range(60):
            try:
                updated = ApprovalRequest.objects.filter(
                    status=ApprovalRequest.STATUS_PENDING
                ).update(status=ApprovalRequest.STATUS_APPROVED, decided_at=timezone.now())
                if updated:
                    return
            except OperationalError:
                pass
            time.sleep(0.03)

    t = threading.Thread(target=approve_latest, daemon=True)
    t.start()
    handler_ok = DjangoApprovalHandler(timeout=3.0, poll_interval=0.05)
    assert handler_ok.request(decision, "make_payment", '{"amount": 1200}') is True
    t.join(timeout=2.0)

    # 3. Deny in background thread
    def deny_latest() -> None:
        for _ in range(60):
            try:
                updated = ApprovalRequest.objects.filter(
                    status=ApprovalRequest.STATUS_PENDING
                ).update(status=ApprovalRequest.STATUS_DENIED, decided_at=timezone.now())
                if updated:
                    return
            except OperationalError:
                pass
            time.sleep(0.03)

    t2 = threading.Thread(target=deny_latest, daemon=True)
    t2.start()
    assert handler_ok.request(decision, "make_payment", '{"amount": 1200}') is False
    t2.join(timeout=2.0)
