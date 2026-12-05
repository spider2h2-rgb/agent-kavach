"""JSON API and server-rendered dashboard views for AgentGuard Console."""

from __future__ import annotations

import csv
import hmac
import json
import logging
import re
from pathlib import Path
from typing import Any

import yaml
from django.conf import settings
from django.contrib import messages
from django.contrib.auth import get_user_model, login
from django.contrib.auth import views as auth_views
from django.contrib.auth.decorators import login_required
from django.contrib.auth.hashers import make_password
from django.core.paginator import Paginator
from django.db import IntegrityError, OperationalError, ProgrammingError
from django.db.models import Count, Max, Q, QuerySet
from django.http import HttpRequest, HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from agentguard import AutonomousGuardedAgent, Decision, Guard, GuardConfig, SessionContext, Verdict
from agentguard.policy import PolicyEngine, PolicyValidationError
from agentguard.scanners.ollama_classifier import OllamaClassifier
from console.audit_backend import DjangoAuditBackend
from console.models import ApprovalRequest, AuditEvent, KavachUser
from console.ratelimit import get_client_ip, rate_limiter

logger = logging.getLogger("agentguard.console")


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


def _hydrate_session_context(
    session_id: str,
    threshold: int,
    window_size: int = 4,
) -> SessionContext:
    agg = AuditEvent.objects.filter(
        session_id=session_id,
        event_type=AuditEvent.EVENT_INPUT_SCAN,
    ).aggregate(max_risk=Max("risk_score"))
    max_risk = int(agg["max_risk"] or 0)
    flagged_qs = AuditEvent.objects.filter(
        session_id=session_id,
        event_type=AuditEvent.EVENT_INPUT_SCAN,
    ).filter(
        Q(verdict__in=[AuditEvent.VERDICT_BLOCK, AuditEvent.VERDICT_NEEDS_APPROVAL])
        | Q(risk_score__gte=threshold)
    )
    flagged_sources = list(flagged_qs.values_list("source", flat=True).distinct())
    recent_rows = list(
        AuditEvent.objects.filter(
            session_id=session_id,
            event_type=AuditEvent.EVENT_INPUT_SCAN,
        )
        .order_by("-timestamp", "-id")[: max(0, window_size - 1)]
        .values_list("redacted_preview", flat=True)
    )
    recent_inputs = [p for p in reversed(recent_rows) if p]
    return SessionContext(
        session_id=session_id,
        untrusted_content_seen=flagged_qs.exists(),
        max_input_risk=max_risk,
        flagged_sources=[s for s in flagged_sources if s],
        input_scans=AuditEvent.objects.filter(
            session_id=session_id,
            event_type=AuditEvent.EVENT_INPUT_SCAN,
        ).count(),
        recent_inputs=recent_inputs,
    )


def _check_api_auth(request: HttpRequest) -> JsonResponse | None:
    if request.user.is_authenticated:
        return None
    expected_key = (getattr(settings, "AGENTGUARD_API_KEY", "") or "").strip()
    if not expected_key:
        if settings.DEBUG:
            logger.warning(
                "AGENTGUARD_API_KEY is not configured; allowing unauthenticated %s in DEBUG mode.",
                request.path,
            )
            return None
        return JsonResponse(
            {"error": "API access disabled: AGENTGUARD_API_KEY must be set when DEBUG is false."},
            status=401,
        )
    provided = request.headers.get("X-API-Key", "")
    if provided and hmac.compare_digest(provided, expected_key):
        return None
    return JsonResponse({"error": "Unauthorized: valid X-API-Key required."}, status=401)


def _check_scan_rate_limit(request: HttpRequest) -> JsonResponse | None:
    if not getattr(settings, "AGENTGUARD_RATE_LIMIT_ENABLED", True):
        return None
    max_req, window = getattr(settings, "AGENTGUARD_API_RATE_LIMIT", (60, 60))
    allowed, retry_after = rate_limiter.allow(
        bucket="api_scan",
        client_ip=get_client_ip(request),
        max_requests=max_req,
        window_seconds=window,
    )
    if allowed:
        return None
    resp = JsonResponse(
        {"error": "Rate limit exceeded on scan API. Retry later.", "retry_after": retry_after},
        status=429,
    )
    resp["Retry-After"] = str(retry_after)
    return resp


class RateLimitedLoginView(auth_views.LoginView):
    """Login view enforcing per-IP POST rate limiting against brute-force attempts."""

    def post(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        if getattr(settings, "AGENTGUARD_RATE_LIMIT_ENABLED", True):
            max_req, window = getattr(settings, "AGENTGUARD_LOGIN_RATE_LIMIT", (10, 300))
            allowed, retry_after = rate_limiter.allow(
                bucket="login",
                client_ip=get_client_ip(request),
                max_requests=max_req,
                window_seconds=window,
            )
            if not allowed:
                resp = HttpResponse(
                    "Too many login attempts. Please try again later.",
                    status=429,
                    content_type="text/plain",
                )
                resp["Retry-After"] = str(retry_after)
                return resp
        return super().post(request, *args, **kwargs)


_USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,150}$")


@require_http_methods(["GET", "POST"])
def register_view(request: HttpRequest) -> HttpResponse:
    """Rate-limited user registration creating standard console accounts and syncing KavachUser."""
    if request.user.is_authenticated:
        return redirect("console:dashboard")

    errors: list[str] = []
    form_values = {"username": "", "email": ""}

    if request.method == "POST":
        if getattr(settings, "AGENTGUARD_RATE_LIMIT_ENABLED", True):
            max_req, window = getattr(settings, "AGENTGUARD_LOGIN_RATE_LIMIT", (10, 300))
            allowed, retry_after = rate_limiter.allow(
                bucket="register",
                client_ip=get_client_ip(request),
                max_requests=max_req,
                window_seconds=window,
            )
            if not allowed:
                resp = HttpResponse(
                    "Too many registration attempts. Please try again later.",
                    status=429,
                    content_type="text/plain",
                )
                resp["Retry-After"] = str(retry_after)
                return resp

        username = request.POST.get("username", "").strip()
        email = request.POST.get("email", "").strip()
        password = request.POST.get("password", "")
        confirm_password = request.POST.get("confirm_password", "")
        form_values = {"username": username, "email": email}

        if not _USERNAME_RE.fullmatch(username):
            errors.append("Username must be 3-150 characters (letters, digits, _, ., -).")
        if not email or "@" not in email or "." not in email.split("@")[-1]:
            errors.append("Please enter a valid email address.")
        if len(password) < 8:
            errors.append("Password must be at least 8 characters long.")
        if password != confirm_password:
            errors.append("Password and Confirm Password do not match.")

        user_model = get_user_model()
        if not errors:
            if user_model.objects.filter(username__iexact=username).exists():
                errors.append("That username is already taken.")
            elif user_model.objects.filter(email__iexact=email).exists():
                errors.append("An account with that email already exists.")
            else:
                try:
                    if (
                        KavachUser.objects.filter(username__iexact=username).exists()
                        or KavachUser.objects.filter(email__iexact=email).exists()
                    ):
                        errors.append("That username or email is already registered.")
                except (OperationalError, ProgrammingError):
                    pass

        if not errors:
            user = user_model.objects.create_user(
                username=username,
                email=email,
                password=password,
            )
            try:
                KavachUser.objects.create(
                    username=username,
                    email=email,
                    password_value=make_password(password),
                )
            except (OperationalError, ProgrammingError, IntegrityError):
                pass

            login(request, user, backend="django.contrib.auth.backends.ModelBackend")
            messages.success(request, f"Welcome {user.username}! Your Agent Kavach account is ready.")
            return redirect("console:dashboard")

    return render(
        request,
        "registration/register.html",
        {"errors": errors, "form_values": form_values},
    )


def _parse_json_body(request: HttpRequest) -> tuple[dict[str, Any] | None, JsonResponse | None]:
    try:
        raw = request.body.decode("utf-8") if request.body else "{}"
        data = json.loads(raw)
        if not isinstance(data, dict):
            return None, JsonResponse({"error": "JSON body must be an object."}, status=400)
        return data, None
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return None, JsonResponse({"error": f"Invalid JSON body: {exc}"}, status=400)


def _filter_events_queryset(request: HttpRequest) -> tuple[QuerySet[AuditEvent], dict[str, str]]:
    qs = AuditEvent.objects.all()
    filters = {
        "verdict": request.GET.get("verdict", "").strip(),
        "tool": request.GET.get("tool", "").strip(),
        "event_type": request.GET.get("event_type", "").strip(),
        "session_id": request.GET.get("session_id", "").strip(),
        "date_from": request.GET.get("date_from", "").strip(),
        "date_to": request.GET.get("date_to", "").strip(),
        "q": request.GET.get("q", "").strip(),
    }

    if filters["verdict"]:
        qs = qs.filter(verdict=filters["verdict"])
    if filters["tool"]:
        qs = qs.filter(tool_name=filters["tool"])
    if filters["event_type"]:
        qs = qs.filter(event_type=filters["event_type"])
    if filters["session_id"]:
        qs = qs.filter(session_id=filters["session_id"])
    if filters["date_from"]:
        qs = qs.filter(timestamp__date__gte=filters["date_from"])
    if filters["date_to"]:
        qs = qs.filter(timestamp__date__lte=filters["date_to"])
    if filters["q"]:
        term = filters["q"]
        qs = qs.filter(
            Q(tool_name__icontains=term)
            | Q(source__icontains=term)
            | Q(redacted_preview__icontains=term)
            | Q(explanation__icontains=term)
            | Q(session_id__icontains=term)
        )
    return qs, filters


def _serialize_event(ev: AuditEvent) -> dict[str, Any]:
    return {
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


def _csv_safe(value: Any) -> str:
    text = str(value if value is not None else "")
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


# ---------------------------------------------------------------------------
# JSON API views (no DRF; plain Django JsonResponse)
# ---------------------------------------------------------------------------


@csrf_exempt
@require_POST
def api_scan_input(request: HttpRequest) -> JsonResponse:
    auth_err = _check_api_auth(request)
    if auth_err is not None:
        return auth_err
    rl_err = _check_scan_rate_limit(request)
    if rl_err is not None:
        return rl_err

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
    ctx = _hydrate_session_context(
        session_id,
        guard.config.session_risk_threshold,
        window_size=guard.config.multi_turn_window,
    )
    decision = guard.scan_input(
        text=text,
        source=source,
        session_id=session_id,
        context=ctx,
    )
    return JsonResponse(decision.model_dump(mode="json"), status=200)


@csrf_exempt
@require_POST
def api_scan_output(request: HttpRequest) -> JsonResponse:
    auth_err = _check_api_auth(request)
    if auth_err is not None:
        return auth_err
    rl_err = _check_scan_rate_limit(request)
    if rl_err is not None:
        return rl_err

    data, parse_err = _parse_json_body(request)
    if parse_err is not None:
        return parse_err
    assert data is not None

    text = data.get("text")
    if not isinstance(text, str):
        return JsonResponse({"error": "'text' field (string) is required."}, status=400)
    session_id = str(data.get("session_id") or "api")
    snippets = data.get("system_prompt_snippets")
    if snippets is not None and not isinstance(snippets, list):
        return JsonResponse({"error": "'system_prompt_snippets' must be a list of strings."}, status=400)

    guard = _build_guard()
    decision = guard.scan_output(
        text=text,
        session_id=session_id,
        system_prompt_snippets=[str(s) for s in snippets] if snippets else None,
    )
    return JsonResponse(decision.model_dump(mode="json"), status=200)


@csrf_exempt
@require_POST
def api_scan_tool_call(request: HttpRequest) -> JsonResponse:
    auth_err = _check_api_auth(request)
    if auth_err is not None:
        return auth_err
    rl_err = _check_scan_rate_limit(request)
    if rl_err is not None:
        return rl_err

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
    ctx = _hydrate_session_context(
        session_id,
        guard.config.session_risk_threshold,
        window_size=guard.config.multi_turn_window,
    )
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

    qs, _ = _filter_events_queryset(request)

    try:
        page_num = max(1, int(request.GET.get("page", "1")))
        page_size = min(100, max(1, int(request.GET.get("page_size", "25"))))
    except ValueError:
        return JsonResponse({"error": "Invalid pagination parameters."}, status=400)

    paginator = Paginator(qs.order_by("-timestamp", "-id"), page_size)
    page_obj = paginator.get_page(page_num)
    results = [_serialize_event(ev) for ev in page_obj.object_list]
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
def api_events_export(request: HttpRequest) -> HttpResponse:
    auth_err = _check_api_auth(request)
    if auth_err is not None:
        return auth_err

    qs, _ = _filter_events_queryset(request)
    events = list(qs.order_by("-timestamp", "-id")[:5000])
    fmt = request.GET.get("format", "csv").strip().lower()

    if fmt == "json":
        resp = JsonResponse({"events": [_serialize_event(ev) for ev in events], "count": len(events)})
        resp["Content-Disposition"] = 'attachment; filename="agentguard_events.json"'
        return resp

    if fmt != "csv":
        return JsonResponse({"error": "Unsupported export format; use 'csv' or 'json'."}, status=400)

    response = HttpResponse(content_type="text/csv; charset=utf-8")
    response["Content-Disposition"] = 'attachment; filename="agentguard_events.csv"'
    writer = csv.writer(response)
    writer.writerow(
        [
            "id",
            "timestamp",
            "session_id",
            "event_type",
            "tool_name",
            "source",
            "verdict",
            "risk_score",
            "layer",
            "triggered_rules",
            "explanation",
            "redacted_preview",
            "args_hash",
        ]
    )
    for ev in events:
        writer.writerow(
            [
                ev.pk,
                ev.timestamp.isoformat(),
                _csv_safe(ev.session_id),
                _csv_safe(ev.event_type),
                _csv_safe(ev.tool_name),
                _csv_safe(ev.source),
                _csv_safe(ev.verdict),
                ev.risk_score,
                _csv_safe(ev.layer),
                _csv_safe(",".join(ev.triggered_rules or [])),
                _csv_safe(ev.explanation),
                _csv_safe(ev.redacted_preview),
                _csv_safe(ev.args_hash),
            ]
        )
    return response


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


@require_GET
def home(request: HttpRequest) -> HttpResponse:
    guard = _build_guard()
    total_rules_count = len(guard.input_scanner.rule_engine.rules)
    tool_count = len(guard.policy_engine.policy_set.tools)
    pending_count = (
        ApprovalRequest.objects.filter(status=ApprovalRequest.STATUS_PENDING).count()
        if request.user.is_authenticated
        else 0
    )
    return render(
        request,
        "console/home.html",
        {
            "active_nav": "home",
            "total_rules_count": total_rules_count,
            "tool_count": tool_count,
            "pending_approvals_count": pending_count,
        },
    )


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
    qs, filters = _filter_events_queryset(request)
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
            "filters": filters,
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
def sessions_list(request: HttpRequest) -> HttpResponse:
    rows = (
        AuditEvent.objects.exclude(session_id="")
        .values("session_id")
        .annotate(
            event_count=Count("id"),
            blocked_count=Count("id", filter=Q(verdict=AuditEvent.VERDICT_BLOCK)),
            approval_count=Count("id", filter=Q(verdict=AuditEvent.VERDICT_NEEDS_APPROVAL)),
            max_risk=Max("risk_score"),
            last_seen=Max("timestamp"),
        )
        .order_by("-last_seen")
    )
    sessions = [
        {
            **row,
            "tainted": row["blocked_count"] > 0 or row["approval_count"] > 0 or row["max_risk"] >= 30,
        }
        for row in rows
    ]
    pending_count = ApprovalRequest.objects.filter(status=ApprovalRequest.STATUS_PENDING).count()
    return render(
        request,
        "console/sessions.html",
        {
            "active_nav": "sessions",
            "sessions": sessions,
            "pending_approvals_count": pending_count,
        },
    )


@login_required
@require_GET
def session_detail(request: HttpRequest, session_id: str) -> HttpResponse:
    events = list(
        AuditEvent.objects.filter(session_id=session_id)
        .prefetch_related("approval_requests")
        .order_by("timestamp", "id")
    )
    ctx = _hydrate_session_context(session_id, threshold=30)
    pending_count = ApprovalRequest.objects.filter(status=ApprovalRequest.STATUS_PENDING).count()
    return render(
        request,
        "console/session_detail.html",
        {
            "active_nav": "sessions",
            "session_id": session_id,
            "events": events,
            "session_ctx": ctx,
            "pending_approvals_count": pending_count,
        },
    )


@login_required
@require_http_methods(["GET", "POST"])
def policies_view(request: HttpRequest) -> HttpResponse:
    policy_path = Path(
        getattr(settings, "AGENTGUARD_POLICY_PATH", "")
        or (Path(settings.BASE_DIR) / "examples" / "policies.yaml")
    )
    yaml_text = policy_path.read_text(encoding="utf-8") if policy_path.exists() else "version: 1\ntools: {}\n"

    if request.method == "POST":
        if not request.user.is_staff:
            return HttpResponse("Forbidden: staff permissions required to save policies.", status=403)
        draft_yaml = request.POST.get("policy_yaml", "")
        yaml_text = draft_yaml
        try:
            parsed = yaml.safe_load(draft_yaml) or {}
            if not isinstance(parsed, dict):
                raise PolicyValidationError("Policy YAML root must be a mapping.")
            PolicyEngine(parsed)
        except (yaml.YAMLError, PolicyValidationError) as exc:
            messages.error(request, f"Policy validation failed (file not saved): {exc}")
        else:
            policy_path.parent.mkdir(parents=True, exist_ok=True)
            policy_path.write_text(draft_yaml, encoding="utf-8")
            messages.success(request, f"Saved and validated policy file ({policy_path.name}).")
            return redirect("console:policies")

    guard = _build_guard()
    rules = guard.input_scanner.rule_engine.rules
    tool_names = sorted(guard.policy_engine.policy_set.tools.keys())
    pending_count = ApprovalRequest.objects.filter(status=ApprovalRequest.STATUS_PENDING).count()
    return render(
        request,
        "console/policies.html",
        {
            "active_nav": "policies",
            "policy_path": str(policy_path),
            "policy_yaml": yaml_text,
            "rules": rules,
            "tool_names": tool_names,
            "pending_approvals_count": pending_count,
        },
    )


@login_required
@require_POST
def policies_dry_run(request: HttpRequest) -> JsonResponse:
    data, parse_err = _parse_json_body(request)
    if parse_err is not None:
        return parse_err
    assert data is not None

    yaml_text = data.get("yaml_text")
    tool_name = str(data.get("tool_name") or "").strip()
    args = data.get("args") or {}
    untrusted_seen = bool(data.get("untrusted_content_seen", False))

    if not isinstance(yaml_text, str):
        return JsonResponse({"error": "'yaml_text' string is required."}, status=400)
    if not tool_name:
        return JsonResponse({"error": "'tool_name' is required."}, status=400)
    if not isinstance(args, dict):
        return JsonResponse({"error": "'args' must be a JSON object."}, status=400)

    try:
        parsed = yaml.safe_load(yaml_text) or {}
        if not isinstance(parsed, dict):
            raise PolicyValidationError("Policy YAML root must be a mapping.")
        engine = PolicyEngine(parsed)
    except (yaml.YAMLError, PolicyValidationError) as exc:
        return JsonResponse({"error": f"Invalid policy YAML: {exc}"}, status=400)

    ctx = SessionContext(session_id="dry-run", untrusted_content_seen=untrusted_seen)
    decision = engine.evaluate(tool_name=tool_name, args=args, context=ctx)
    return JsonResponse(decision.model_dump(mode="json"), status=200)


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


@login_required
@require_GET
def agent_console(request: HttpRequest) -> HttpResponse:
    guard = _build_guard(llm_timeout=0.5)
    llm_status = guard.check_llm_ready()
    pending_count = ApprovalRequest.objects.filter(status=ApprovalRequest.STATUS_PENDING).count()
    return render(
        request,
        "console/agent.html",
        {
            "active_nav": "agent",
            "pending_approvals_count": pending_count,
            "llm_status": llm_status,
        },
    )


@csrf_exempt
@require_POST
def api_agent_run(request: HttpRequest) -> JsonResponse:
    auth_err = _check_api_auth(request)
    if auth_err is not None:
        return auth_err
    rl_err = _check_scan_rate_limit(request)
    if rl_err is not None:
        return rl_err

    data, parse_err = _parse_json_body(request)
    if parse_err is not None:
        return parse_err
    assert data is not None

    goal = data.get("goal")
    if not isinstance(goal, str) or not goal.strip():
        return JsonResponse({"error": "'goal' field (non-empty string) is required."}, status=400)

    session_id = str(data.get("session_id") or "agent-web-1").strip() or "agent-web-1"
    autonomy_level = str(data.get("autonomy_level") or "balanced").strip()
    if autonomy_level not in {"strict", "balanced", "autonomous_low_risk"}:
        return JsonResponse(
            {"error": "'autonomy_level' must be one of strict, balanced, autonomous_low_risk."},
            status=400,
        )
    mode = str(data.get("mode") or "auto").strip()
    if mode not in {"auto", "ollama", "deterministic"}:
        return JsonResponse(
            {"error": "'mode' must be one of auto, ollama, deterministic."},
            status=400,
        )

    guard = _build_guard()
    ctx = _hydrate_session_context(
        session_id,
        guard.config.session_risk_threshold,
        window_size=guard.config.multi_turn_window,
    )

    def _create_pending_approval(tool_name: str, decision: Decision) -> int | None:
        event_id = decision.metadata.get("audit_event_id")
        event_obj = AuditEvent.objects.filter(pk=event_id).first() if event_id else None
        if event_obj is None:
            return None
        req = ApprovalRequest.objects.create(
            event=event_obj,
            tool_name=tool_name,
            redacted_args=str(decision.metadata.get("redacted_preview", ""))[:200],
            status=ApprovalRequest.STATUS_PENDING,
        )
        return req.pk

    agent = AutonomousGuardedAgent(
        guard=guard,
        mode=mode,  # type: ignore[arg-type]
        autonomy_level=autonomy_level,  # type: ignore[arg-type]
        on_approval_needed=_create_pending_approval,
    )
    result = agent.run(goal=goal.strip(), session_id=session_id, context=ctx)
    return JsonResponse(result.model_dump(mode="json"), status=200)
