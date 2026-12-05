"""Django admin registrations for AgentGuard console models."""

from django.contrib import admin

from console.models import ApprovalRequest, AuditEvent, KavachUser


@admin.register(KavachUser)
class KavachUserAdmin(admin.ModelAdmin):
    list_display = ("id", "username", "email")
    search_fields = ("username", "email")
    exclude = ("password_value",)
    readonly_fields = ("id",)


@admin.register(AuditEvent)
class AuditEventAdmin(admin.ModelAdmin):
    list_display = ("id", "timestamp", "event_type", "tool_name", "source", "verdict", "risk_score", "layer")
    list_filter = ("verdict", "event_type", "layer", "tool_name")
    search_fields = ("session_id", "tool_name", "source", "redacted_preview", "explanation")
    readonly_fields = ("timestamp", "args_hash")


@admin.register(ApprovalRequest)
class ApprovalRequestAdmin(admin.ModelAdmin):
    list_display = ("id", "created_at", "tool_name", "status", "decided_at", "decided_by")
    list_filter = ("status", "tool_name")
    search_fields = ("tool_name", "redacted_args")
    readonly_fields = ("created_at",)
