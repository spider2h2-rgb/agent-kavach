"""JSON API and server-rendered dashboard views for AgentGuard Console."""

from __future__ import annotations

import hmac
import json
from pathlib import Path
from typing import Any

from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.paginator import Paginator
from django.db.models import Max, Q
from django.http import HttpRequest, HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from agentguard import Guard, GuardConfig, SessionContext, Verdict
from agentguard.scanners.ollama_classifier import OllamaClassifier
from console.audit_backend import DjangoAuditBackend
from console.models import ApprovalRequest, AuditEvent


def _build_guard(llm_timeout: float | None = None) -> Guard:
    cfg = GuardConfig.load()
    if llm_timeout is not None:
        cfg = cfg.model_copy(update={"ollama_timeout": llm_timeout})
    policy_path = getattr(settings, "AGENTGUARD_POLICY_PATH", "")
    policies = policy_path if policy_path and Path(policy_path).exists() else None
    return Guard(
        config=cfg,
        policies=policies,
        audit=DjangoAuditBackend(),
        classifier=OllamaClassifier(config=cfg),
    )


def _hydrate_session_context(session_id: str, threshold: int) -> SessionContext:
    agg = AuditEvent.objects.filter(
        session_id=session_id,
        event_type=AuditEvent.EVENT_INPUT_SCAN,
    ).aggregate(max_risk=Max("risk_score"))
    max_risk = int(agg["max_risk"] or 0)
    flagged_qs = AuditEvent.objects.filter(
        session_id=session_id,
        event_type=AuditEvent.EVENT_INPUT_SCAN,
    ).filter(Q(verdict__in=[AuditEvent.VERDICT_BLOCK, AuditEvent.VERDICT_NEEDS_APPROVAL]) | Q(risk_score__gte=threshold))
    flagged_sources = list(
        flagged_qs.values_list("source", flat=True).distinct()
    )
    return SessionContext(
        session_id=session_id,
        untrusted_content_seen=flagged_qs.exists(),
        max_input_risk=max_risk,
        flagged_sources=[s for s in flagged_sources if s],
        input_scans=AuditEvent.objects.filter(
            session_id=session_id,
            event_type=AuditEvent.EVENT_INPUT_SCAN,
        ).count(),
    )


def _check_api_auth(request: HttpRequest) -> JsonResponse | None:
    expected_key = getattr(settings, "AGENTGUARD_API_KEY", "") or ""
    if not expected_key:
        return None
    if request.user.is_authenticated:
        return None
    provided = request.headers.get("X-API-Key", "")
    if provided and hmac.compare_digest(provided, expected_key):
        return None
    return JsonResponse({"error": "Unauthorized: valid X-API-Key required."}, status=401)


def _parse_json_body(request: HttpRequest) -> tuple[dict[str, Any] | None, JsonResponse | None]:
    try:
        raw = request.body.decode("utf-8") if request.body else "{}"
        data = json.loads(raw)
        if not isinstance(data, dict):
            return None, JsonResponse({"error": "JSON body must be an object."}, status=400)
        return data, None
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return None, JsonResponse({"error": f"Invalid JSON body: {exc}"}, status=400)


# ---------------------------------------------------------------------------
# JSON API views (no DRF; plain Django JsonResponse)
# ---------------------------------------------------------------------------


@csrf_exempt
@require_POST
def api_scan_input(request: HttpRequest) -> JsonResponse:
    auth_err = _check_api_auth(request)
    if auth_err is not None:
        return auth_err

    data, parse_err = _parse_json_body(request)
    if parse_err is not None:
        return parse_err
    assert data is not None

    text = data.get("text")
    if not isinstance(text, str):
        return JsonResponse({"error": "'text' field (string) is required."}, status=400)
    source = str(data.get("source") or "web")
    session_id = str(data.get("session_id") or "api")

    guard = _build_guard()
    decision = guard.scan_input(text=text, source=source, session_id=session_id)
    return JsonResponse(decision.model_dump(mode="json"), status=200)


@csrf_exempt
@require_POST
def api_scan_tool_call(request: HttpRequest) -> JsonResponse:
    auth_err = _check_api_auth(request)
    if auth_err is not None:
        return auth_err

    data, parse_err = _parse_json_body(request)
    if parse_err is not None:
        return parse_err
    assert data is not None

    tool_name = data.get("tool_name")
    if not isinstance(tool_name, str) or not tool_name.strip():
        return JsonResponse({"error": "'tool_name' field (non-empty string) is required."}, status=400)
    args = data.get("args") or {}
    if not isinstance(args, dict):
        return JsonResponse({"error": "'args' field must be an object."}, status=400)

    session_id = str(data.get("session_id") or "api")
    create_approval = bool(data.get("create_approval", False))

    guard = _build_guard()
    ctx = _hydrate_session_context(session_id, guard.config.session_risk_threshold)
    decision = guard.check_tool_call(
        tool_name=tool_name.strip(),
        args=args,
        context=ctx,
        session_id=session_id,
    )

    payload = decision.model_dump(mode="json")
    if create_approval and decision.verdict == Verdict.NEEDS_APPROVAL:
        event_id = decision.metadata.get("audit_event_id")
        event_obj = AuditEvent.objects.filter(pk=event_id).first() if event_id else None
        if event_obj is not None:
            req = ApprovalRequest.objects.create(
                event=event_obj,
                tool_name=tool_name.strip(),
                redacted_args=str(decision.metadata.get("redacted_preview", ""))[:200],
                status=ApprovalRequest.STATUS_PENDING,
            )
            payload["approval_id"] = req.pk

    return JsonResponse(payload, status=200)


@require_GET
def api_events(request: HttpRequest) -> JsonResponse:
    auth_err = _check_api_auth(request)
    if auth_err is not None:
        return auth_err

    qs = AuditEvent.objects.all()
    verdict = request.GET.get("verdict", "").strip()
    tool = request.GET.get("tool", "").strip()
    event_type = request.GET.get("event_type", "").strip()
    session_id = request.GET.get("session_id", "").strip()
    q = request.GET.get("q", "").strip()
    date_from = request.GET.get("date_from", "").strip()
    date_to = request.GET.get("date_to", "").strip()

    if verdict:
        qs = qs.filter(verdict=verdict)
    if tool:
        qs = qs.filter(tool_name=tool)
    if event_type:
        qs = qs.filter(event_type=event_type)
    if session_id:
        qs = qs.filter(session_id=session_id)
    if date_from:
        qs = qs.filter(timestamp__date__gte=date_from)
    if date_to:
        qs = qs.filter(timestamp__date__lte=date_to)
    if q:
        qs = qs.filter(
            Q(tool_name__icontains=q)
            | Q(source__icontains=q)
            | Q(redacted_preview__icontains=q)
            | Q(explanation__icontains=q)
            | Q(session_id__icontains=q)
        )

    try:
        page_num = max(1, int(request.GET.get("page", "1")))
        page_size = min(100, max(1, int(request.GET.get("page_size", "25"))))
    except ValueError:
        return JsonResponse({"error": "Invalid pagination parameters."}, status=400)

    paginator = Paginator(qs.order_by("-timestamp", "-id"), page_size)
    page_obj = paginator.get_page(page_num)

    results = [
        {
            "id": ev.pk,
            "timestamp": ev.timestamp.isoformat(),
            "session_id": ev.session_id,
            "event_type": ev.event_type,
            "tool_name": ev.tool_name,
            "source": ev.source,
            "args_hash": ev.args_hash,
            "redacted_preview": ev.redacted_preview,
            "verdict": ev.verdict,
            "risk_score": ev.risk_score,
            "triggered_rules": ev.triggered_rules,
            "explanation": ev.explanation,
            "layer": ev.layer,
        }
        for ev in page_obj.object_list
    ]
    return JsonResponse(
        {
            "results": results,
            "total": paginator.count,
            "page": page_obj.number,
            "page_size": page_size,
            "total_pages": paginator.num_pages,
        }
    )


@require_GET
def api_stats(request: HttpRequest) -> JsonResponse:
    auth_err = _check_api_auth(request)
    if auth_err is not None:
        return auth_err

    stats = DjangoAuditBackend().stats()
    stats["pending_approvals"] = ApprovalRequest.objects.filter(
        status=ApprovalRequest.STATUS_PENDING
    ).count()
    return JsonResponse(stats)


@require_GET
def api_health(request: HttpRequest) -> JsonResponse:
    db_ok = True
    try:
        AuditEvent.objects.count()
    except Exception:
        db_ok = False

    payload: dict[str, Any] = {
        "status": "ok" if db_ok else "degraded",
        "database": "ok" if db_ok else "error",
    }
    if request.GET.get("llm") == "1":
        guard = _build_guard(llm_timeout=1.5)
        payload["llm"] = guard.check_llm_ready()
    return JsonResponse(payload, status=200 if db_ok else 503)


# ---------------------------------------------------------------------------
# Dashboard UI views (Django Auth + CSRF)
# ---------------------------------------------------------------------------


@login_required
@require_GET
def dashboard(request: HttpRequest) -> HttpResponse:
    stats = DjangoAuditBackend().stats()
    total = stats["total"] or 1
    breakdown = stats["verdict_breakdown"]
    allow_pct = round((breakdown["ALLOW"] / total) * 100) if stats["total"] else 0
    approval_pct = round((breakdown["NEEDS_APPROVAL"] / total) * 100) if stats["total"] else 0
    block_pct = round((breakdown["BLOCK"] / total) * 100) if stats["total"] else 0

    recent_events = AuditEvent.objects.order_by("-timestamp", "-id")[:15]
    pending_count = ApprovalRequest.objects.filter(status=ApprovalRequest.STATUS_PENDING).count()

    return render(
        request,
        "console/dashboard.html",
        {
            "active_nav": "dashboard",
            "stats": stats,
            "allow_pct": allow_pct,
            "approval_pct": approval_pct,
            "block_pct": block_pct,
            "recent_events": recent_events,
            "pending_approvals_count": pending_count,
        },
    )


@login_required
@require_GET
def events_list(request: HttpRequest) -> HttpResponse:
    qs = AuditEvent.objects.all()
    verdict = request.GET.get("verdict", "").strip()
    tool = request.GET.get("tool", "").strip()
    date_from = request.GET.get("date_from", "").strip()
    date_to = request.GET.get("date_to", "").strip()
    q = request.GET.get("q", "").strip()

    if verdict:
        qs = qs.filter(verdict=verdict)
    if tool:
        qs = qs.filter(tool_name=tool)
    if date_from:
        qs = qs.filter(timestamp__date__gte=date_from)
    if date_to:
        qs = qs.filter(timestamp__date__lte=date_to)
    if q:
        qs = qs.filter(
            Q(tool_name__icontains=q)
            | Q(source__icontains=q)
            | Q(redacted_preview__icontains=q)
            | Q(explanation__icontains=q)
            | Q(session_id__icontains=q)
        )

    paginator = Paginator(qs.order_by("-timestamp", "-id"), 25)
    page_obj = paginator.get_page(request.GET.get("page", 1))
    tools = list(
        AuditEvent.objects.exclude(tool_name="")
        .values_list("tool_name", flat=True)
        .distinct()
        .order_by("tool_name")
    )
    pending_count = ApprovalRequest.objects.filter(status=ApprovalRequest.STATUS_PENDING).count()

    return render(
        request,
        "console/events.html",
        {
            "active_nav": "events",
            "page_obj": page_obj,
            "tools": tools,
            "filters": {
                "verdict": verdict,
                "tool": tool,
                "date_from": date_from,
                "date_to": date_to,
                "q": q,
            },
            "pending_approvals_count": pending_count,
        },
    )


@login_required
@require_GET
def event_detail(request: HttpRequest, event_id: int) -> HttpResponse:
    event = get_object_or_404(AuditEvent, pk=event_id)
    approvals = event.approval_requests.all()
    pending_count = ApprovalRequest.objects.filter(status=ApprovalRequest.STATUS_PENDING).count()
    return render(
        request,
        "console/event_detail.html",
        {
            "active_nav": "events",
            "event": event,
            "approvals": approvals,
            "pending_approvals_count": pending_count,
        },
    )


@login_required
@require_GET
def approvals_list(request: HttpRequest) -> HttpResponse:
    pending = ApprovalRequest.objects.select_related("event").filter(
        status=ApprovalRequest.STATUS_PENDING
    )
    history = ApprovalRequest.objects.select_related("event", "decided_by").exclude(
        status=ApprovalRequest.STATUS_PENDING
    )[:30]
    return render(
        request,
        "console/approvals.html",
        {
            "active_nav": "approvals",
            "pending_requests": pending,
            "history_requests": history,
            "pending_approvals_count": pending.count(),
        },
    )


@login_required
@require_POST
def approval_decide(request: HttpRequest, approval_id: int) -> HttpResponse:
    req = get_object_or_404(ApprovalRequest, pk=approval_id)
    action = request.POST.get("action", "").strip().lower()
    if action not in {"approve", "deny"}:
        messages.error(request, "Invalid approval action.")
        return redirect("console:approvals")

    if req.status != ApprovalRequest.STATUS_PENDING:
        messages.warning(request, f"Approval #{req.pk} was already {req.status}.")
        return redirect("console:approvals")

    req.status = (
        ApprovalRequest.STATUS_APPROVED if action == "approve" else ApprovalRequest.STATUS_DENIED
    )
    req.decided_at = timezone.now()
    req.decided_by = request.user
    req.save(update_fields=["status", "decided_at", "decided_by"])
    messages.success(request, f"Approval #{req.pk} ({req.tool_name}) marked {req.status}.")
    return redirect("console:approvals")


@login_required
@require_http_methods(["GET"])
def playground(request: HttpRequest) -> HttpResponse:
    guard = _build_guard()
    tool_names = sorted(guard.policy_engine.policy_set.tools.keys())
    pending_count = ApprovalRequest.objects.filter(status=ApprovalRequest.STATUS_PENDING).count()
    return render(
        request,
        "console/playground.html",
        {
            "active_nav": "playground",
            "tool_names": tool_names,
            "pending_approvals_count": pending_count,
        },
    )
