"""Django ORM implementation of AgentGuard's AuditBackend."""

from __future__ import annotations

from typing import Any

from django.db.models import Avg, Q

from agentguard.audit import AuditBackend, AuditEventRecord
from agentguard.decisions import Verdict
from console.models import AuditEvent


class DjangoAuditBackend(AuditBackend):
    """Persists and queries AgentGuard audit events via Django ORM."""

    @staticmethod
    def _model_to_record(obj: AuditEvent) -> AuditEventRecord:
        return AuditEventRecord(
            id=obj.pk,
            timestamp=obj.timestamp,
            session_id=obj.session_id,
            event_type=obj.event_type,  # type: ignore[arg-type]
            tool_name=obj.tool_name,
            source=obj.source,
            args_hash=obj.args_hash,
            redacted_preview=obj.redacted_preview,
            verdict=Verdict(obj.verdict),
            risk_score=obj.risk_score,
            triggered_rules=list(obj.triggered_rules or []),
            explanation=obj.explanation,
            layer=obj.layer,  # type: ignore[arg-type]
        )

    def record(self, event: AuditEventRecord) -> int:
        clean = event.sanitized()
        row = AuditEvent.objects.create(
            timestamp=clean.timestamp,
            session_id=clean.session_id,
            event_type=clean.event_type,
            tool_name=clean.tool_name,
            source=clean.source,
            args_hash=clean.args_hash,
            redacted_preview=clean.redacted_preview,
            verdict=clean.verdict.value,
            risk_score=clean.risk_score,
            triggered_rules=list(clean.triggered_rules),
            explanation=clean.explanation,
            layer=clean.layer,
        )
        return int(row.pk)

    def recent(self, n: int = 50) -> list[AuditEventRecord]:
        qs = AuditEvent.objects.order_by("-timestamp", "-id")[: max(0, n)]
        return [self._model_to_record(obj) for obj in qs]

    def stats(self) -> dict[str, Any]:
        qs = AuditEvent.objects.all()
        total = qs.count()
        allow_count = qs.filter(verdict=AuditEvent.VERDICT_ALLOW).count()
        blocked_count = qs.filter(verdict=AuditEvent.VERDICT_BLOCK).count()
        needs_approval_count = qs.filter(verdict=AuditEvent.VERDICT_NEEDS_APPROVAL).count()
        avg_val = qs.aggregate(avg=Avg("risk_score"))["avg"]
        avg_risk = round(float(avg_val), 2) if avg_val is not None else 0.0

        rule_counts: dict[str, int] = {}
        for rules in qs.values_list("triggered_rules", flat=True):
            if isinstance(rules, list):
                for r in rules:
                    rule_counts[r] = rule_counts.get(r, 0) + 1
        top_rules = sorted(rule_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:10]

        return {
            "total": total,
            "allow_count": allow_count,
            "blocked_count": blocked_count,
            "needs_approval_count": needs_approval_count,
            "avg_risk": avg_risk,
            "verdict_breakdown": {
                "ALLOW": allow_count,
                "NEEDS_APPROVAL": needs_approval_count,
                "BLOCK": blocked_count,
            },
            "top_rules": [{"rule": k, "count": v} for k, v in top_rules],
        }

    def query(
        self,
        filters: dict[str, Any] | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[AuditEventRecord]:
        flt = filters or {}
        qs = AuditEvent.objects.all()

        if flt.get("verdict"):
            qs = qs.filter(verdict=str(flt["verdict"]))
        if flt.get("tool_name"):
            qs = qs.filter(tool_name=str(flt["tool_name"]))
        if flt.get("event_type"):
            qs = qs.filter(event_type=str(flt["event_type"]))
        if flt.get("session_id"):
            qs = qs.filter(session_id=str(flt["session_id"]))
        if flt.get("date_from"):
            qs = qs.filter(timestamp__date__gte=flt["date_from"])
        if flt.get("date_to"):
            qs = qs.filter(timestamp__date__lte=flt["date_to"])
        if flt.get("q"):
            term = str(flt["q"]).strip()
            if term:
                qs = qs.filter(
                    Q(tool_name__icontains=term)
                    | Q(source__icontains=term)
                    | Q(redacted_preview__icontains=term)
                    | Q(explanation__icontains=term)
                    | Q(session_id__icontains=term)
                )

        qs = qs.order_by("-timestamp", "-id")[offset : offset + max(0, limit)]
        return [self._model_to_record(obj) for obj in qs]
