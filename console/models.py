"""Django ORM models for AgentGuard audit events and human approval requests."""

from __future__ import annotations

from django.conf import settings
from django.db import models
from django.utils import timezone


class KavachUser(models.Model):
    """Unmanaged mapping to the existing MySQL `user` table (id, username, email, pass)."""

    id = models.AutoField(primary_key=True)
    username = models.CharField(max_length=150, unique=True)
    email = models.EmailField(max_length=254, null=True, blank=True, default="")
    password_value = models.CharField(max_length=255, db_column="pass")

    class Meta:
        db_table = "user"
        managed = False
        verbose_name = "Kavach User"
        verbose_name_plural = "Kavach Users"

    def __str__(self) -> str:
        return f"{self.username} ({self.email})" if self.email else self.username


class AuditEvent(models.Model):
    """Persisted audit trail for every input scan and tool-call decision."""

    EVENT_INPUT_SCAN = "input_scan"
    EVENT_TOOL_CALL = "tool_call"
    EVENT_OUTPUT_SCAN = "output_scan"
    EVENT_TYPE_CHOICES = [
        (EVENT_INPUT_SCAN, "Input Scan"),
        (EVENT_TOOL_CALL, "Tool Call"),
        (EVENT_OUTPUT_SCAN, "Output Scan"),
    ]

    VERDICT_ALLOW = "ALLOW"
    VERDICT_NEEDS_APPROVAL = "NEEDS_APPROVAL"
    VERDICT_BLOCK = "BLOCK"
    VERDICT_CHOICES = [
        (VERDICT_ALLOW, "ALLOW"),
        (VERDICT_NEEDS_APPROVAL, "NEEDS_APPROVAL"),
        (VERDICT_BLOCK, "BLOCK"),
    ]

    timestamp = models.DateTimeField(default=timezone.now, db_index=True)
    session_id = models.CharField(max_length=128, blank=True, default="", db_index=True)
    event_type = models.CharField(max_length=32, choices=EVENT_TYPE_CHOICES, db_index=True)
    tool_name = models.CharField(max_length=128, blank=True, default="", db_index=True)
    source = models.CharField(max_length=64, blank=True, default="")
    args_hash = models.CharField(max_length=64, blank=True, default="")
    redacted_preview = models.CharField(max_length=200, blank=True, default="")
    verdict = models.CharField(max_length=24, choices=VERDICT_CHOICES, db_index=True)
    risk_score = models.PositiveSmallIntegerField(default=0)
    triggered_rules = models.JSONField(default=list, blank=True)
    explanation = models.TextField(blank=True, default="")
    layer = models.CharField(max_length=32, default="rules")

    class Meta:
        ordering = ["-timestamp", "-id"]

    def __str__(self) -> str:
        target = self.tool_name or self.source or self.event_type
        return f"[{self.verdict}] {target} (risk={self.risk_score})"


class ApprovalRequest(models.Model):
    """Pending or resolved human-in-the-loop approval request."""

    STATUS_PENDING = "pending"
    STATUS_APPROVED = "approved"
    STATUS_DENIED = "denied"
    STATUS_EXPIRED = "expired"
    STATUS_CHOICES = [
        (STATUS_PENDING, "Pending"),
        (STATUS_APPROVED, "Approved"),
        (STATUS_DENIED, "Denied"),
        (STATUS_EXPIRED, "Expired"),
    ]

    created_at = models.DateTimeField(default=timezone.now, db_index=True)
    event = models.ForeignKey(
        AuditEvent,
        on_delete=models.CASCADE,
        related_name="approval_requests",
    )
    tool_name = models.CharField(max_length=128, db_index=True)
    redacted_args = models.CharField(max_length=200, blank=True, default="")
    status = models.CharField(
        max_length=16,
        choices=STATUS_CHOICES,
        default=STATUS_PENDING,
        db_index=True,
    )
    decided_at = models.DateTimeField(null=True, blank=True)
    decided_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="agentguard_decisions",
    )

    class Meta:
        ordering = ["-created_at", "-id"]

    def __str__(self) -> str:
        return f"Approval #{self.pk} {self.tool_name} ({self.status})"
