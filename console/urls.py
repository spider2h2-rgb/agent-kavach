"""URL routing for AgentGuard Console UI and JSON API."""

from django.urls import path

from console import views

app_name = "console"

urlpatterns = [
    # Dashboard UI
    path("", views.dashboard, name="dashboard"),
    path("events/", views.events_list, name="events"),
    path("events/<int:event_id>/", views.event_detail, name="event_detail"),
    path("approvals/", views.approvals_list, name="approvals"),
    path("approvals/<int:approval_id>/decide/", views.approval_decide, name="approval_decide"),
    path("playground/", views.playground, name="playground"),
    # JSON API
    path("api/scan/input", views.api_scan_input, name="api_scan_input"),
    path("api/scan/tool-call", views.api_scan_tool_call, name="api_scan_tool_call"),
    path("api/events", views.api_events, name="api_events"),
    path("api/stats", views.api_stats, name="api_stats"),
    path("api/health", views.api_health, name="api_health"),
]
