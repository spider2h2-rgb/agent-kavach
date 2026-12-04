"""Django ORM ApprovalHandler creating pending ApprovalRequest rows and polling."""

from __future__ import annotations

import time
from typing import Any

from django.db import OperationalError
from django.utils import timezone

from agentguard.approval import ApprovalHandler
from agentguard.audit import MAX_PREVIEW_LEN
from agentguard.decisions import Decision
from agentguard.scanners.sensitive import redact_text
from console.models import ApprovalRequest, AuditEvent


class DjangoApprovalHandler(ApprovalHandler):
    """Creates a pending ApprovalRequest in Django DB and waits for dashboard resolution."""

    def __init__(self, timeout: float = 120.0, poll_interval: float = 0.5) -> None:
        self.timeout = timeout
        self.poll_interval = poll_interval

    def request(
        self,
        decision: Decision,
        tool_name: str,
        redacted_args: str,
        event_id: Any = None,
    ) -> bool:
        clean_args = redact_text(redacted_args)
        if len(clean_args) > MAX_PREVIEW_LEN:
            clean_args = clean_args[: MAX_PREVIEW_LEN - 3] + "..."

        event_obj = None
        if event_id is not None:
            event_obj = AuditEvent.objects.filter(pk=event_id).first()
        if event_obj is None:
            event_obj = AuditEvent.objects.create(
                event_type=AuditEvent.EVENT_TOOL_CALL,
                tool_name=tool_name,
                redacted_preview=clean_args,
                verdict=decision.verdict.value,
                risk_score=decision.risk_score,
                triggered_rules=list(decision.triggered_rules),
                explanation=redact_text(decision.explanation),
                layer=decision.layer,
            )

        req = ApprovalRequest.objects.create(
            event=event_obj,
            tool_name=tool_name,
            redacted_args=clean_args,
            status=ApprovalRequest.STATUS_PENDING,
        )

        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(self.poll_interval, remaining))
            try:
                status = (
                    ApprovalRequest.objects.filter(pk=req.pk)
                    .values_list("status", flat=True)
                    .first()
                )
            except OperationalError:
                continue
            if status == ApprovalRequest.STATUS_APPROVED:
                return True
            if status in {ApprovalRequest.STATUS_DENIED, ApprovalRequest.STATUS_EXPIRED}:
                return False

        ApprovalRequest.objects.filter(
            pk=req.pk,
            status=ApprovalRequest.STATUS_PENDING,
        ).update(
            status=ApprovalRequest.STATUS_EXPIRED,
            decided_at=timezone.now(),
        )
        return False
