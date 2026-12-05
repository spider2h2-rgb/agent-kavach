"""URL routing for AgentGuard Console UI and JSON API."""

from django.urls import path

from console import views

app_name = "console"

urlpatterns = [
    # Public Home & Dashboard UI
    path("home/", views.home, name="home"),
    path("", views.dashboard, name="dashboard"),
    path("events/", views.events_list, name="events"),
    path("events/<int:event_id>/", views.event_detail, name="event_detail"),
    path("sessions/", views.sessions_list, name="sessions"),
    path("sessions/<str:session_id>/", views.session_detail, name="session_detail"),
    path("policies/", views.policies_view, name="policies"),
    path("policies/dry-run/", views.policies_dry_run, name="policies_dry_run"),
    path("approvals/", views.approvals_list, name="approvals"),
    path("approvals/<int:approval_id>/decide/", views.approval_decide, name="approval_decide"),
    path("playground/", views.playground, name="playground"),
    path("agent/", views.agent_console, name="agent"),
    # JSON API
    path("api/agent/run", views.api_agent_run, name="api_agent_run"),
    path("api/scan/input", views.api_scan_input, name="api_scan_input"),
    path("api/scan/output", views.api_scan_output, name="api_scan_output"),
    path("api/scan/tool-call", views.api_scan_tool_call, name="api_scan_tool_call"),
    path("api/events", views.api_events, name="api_events"),
    path("api/events/export", views.api_events_export, name="api_events_export"),
    path("api/stats", views.api_stats, name="api_stats"),
    path("api/health", views.api_health, name="api_health"),
]
