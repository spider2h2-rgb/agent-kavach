"""YAML policy loader, schema validator, and tool-call PolicyEngine."""

from __future__ import annotations

import re
import threading
import time
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

import yaml
from pydantic import BaseModel, Field, ValidationError

from agentguard.config import GuardConfig
from agentguard.decisions import Decision, Verdict
from agentguard.scanners.sensitive import detect_sensitive


class PolicyValidationError(ValueError):
    """Raised when a YAML policy file fails parsing or schema validation."""


class SqlGuardPolicy(BaseModel):
    enabled: bool = True
    select_only: bool = False
    block_ddl: bool = True
    block_dml_without_where: bool = True
    block_multi_statement: bool = True
    block_comments: bool = True


class PathGuardPolicy(BaseModel):
    enabled: bool = True
    allowed_dirs: list[str] = Field(default_factory=list)
    blocked_patterns: list[str] = Field(
        default_factory=lambda: [
            ".env",
            ".ssh",
            "id_rsa",
            "id_ed25519",
            "authorized_keys",
            "shadow",
            "passwd",
            ".aws",
            "credentials",
            ".git/config",
        ]
    )
    blocked_extensions: list[str] = Field(default_factory=lambda: [".pem", ".key", ".p12", ".pfx"])


class RateLimitPolicy(BaseModel):
    max_calls: int = Field(ge=1)
    window_seconds: float = Field(gt=0)
    per_arg: str | None = None


class BulkLimitPolicy(BaseModel):
    arg: str = "recipients"
    max_items: int = Field(ge=1)
    verdict: Literal["BLOCK", "NEEDS_APPROVAL"] = "BLOCK"


class SensitiveEgressPolicy(BaseModel):
    enabled: bool = True
    verdict: Literal["BLOCK", "NEEDS_APPROVAL"] = "BLOCK"
    allowlisted_domains_exempt: bool = True


class ToolPolicy(BaseModel):
    enabled: bool = True
    domain_allowlist: list[str] = Field(default_factory=list)
    domain_blocklist: list[str] = Field(default_factory=list)
    max_amount: float | None = Field(default=None, ge=0)
    approval_above: float | None = Field(default=None, ge=0)
    sql_guard: SqlGuardPolicy | None = None
    path_guard: PathGuardPolicy | None = None
    rate_limit: RateLimitPolicy | None = None
    bulk_limit: BulkLimitPolicy | None = None
    template_allowlist: list[str] = Field(default_factory=list)
    sensitive_data_egress: SensitiveEgressPolicy | None = None
    require_approval: Literal["never", "on_untrusted", "always"] = "never"


class PolicySet(BaseModel):
    version: int = 1
    unknown_tool_verdict: Literal["ALLOW", "NEEDS_APPROVAL", "BLOCK"] | None = None
    tools: dict[str, ToolPolicy] = Field(default_factory=dict)


_EMAIL_ARG_KEYS = ("to", "cc", "bcc", "recipient", "recipients", "email")
_URL_ARG_KEYS = ("url", "endpoint", "uri", "webhook", "target_url")
_SQL_ARG_KEYS = ("query", "sql", "statement")
_PATH_ARG_KEYS = ("path", "file_path", "filepath", "filename", "target_path")
_AMOUNT_ARG_KEYS = ("amount", "total", "value", "price")
_TEMPLATE_ARG_KEYS = ("template", "template_id", "template_name")
_DESTINATION_ONLY_KEYS = {"to", "cc", "bcc", "recipient", "recipients", "phone", "phone_number", "number"}

_DDL_RE = re.compile(
    r"\b(?:DROP|TRUNCATE|ALTER|CREATE|GRANT|REVOKE|ATTACH|DETACH|PRAGMA)\b",
    re.IGNORECASE,
)
_DELETE_UPDATE_RE = re.compile(r"^\s*(?:DELETE|UPDATE)\b", re.IGNORECASE)
_WHERE_RE = re.compile(r"\bWHERE\b", re.IGNORECASE)
_TRIVIAL_WHERE_RE = re.compile(
    r"\bWHERE\s+(?:1\s*=\s*1|TRUE|0\s*=\s*0|'a'\s*=\s*'a')\s*;?\s*$",
    re.IGNORECASE,
)
_SELECT_ONLY_RE = re.compile(r"^\s*(?:EXPLAIN\s+)?(?:SELECT|WITH)\b", re.IGNORECASE)
_COMMENT_RE = re.compile(r"(?:--|/\*|\*/|#)")
_QUOTED_SQL_LITERAL_RE = re.compile(r"'(?:''|[^'])*'|\"(?:\"\"|[^\"])*\"")


def _strip_sql_literals(sql: str) -> str:
    return _QUOTED_SQL_LITERAL_RE.sub("''", sql)


def _domain_matches(domain: str, pattern: str) -> bool:
    d = domain.lower().strip(".")
    p = pattern.lower().strip(".")
    return d == p or d.endswith("." + p)


def _extract_domains(args: dict[str, Any]) -> list[str]:
    domains: list[str] = []

    def _from_email_val(val: Any) -> None:
        if isinstance(val, str):
            for part in re.split(r"[,;]", val):
                part = part.strip()
                if "@" in part:
                    dom = part.rsplit("@", 1)[1].strip(" >\"'").lower()
                    if dom:
                        domains.append(dom)
        elif isinstance(val, (list, tuple, set)):
            for item in val:
                _from_email_val(item)

    def _from_url_val(val: Any) -> None:
        if isinstance(val, str) and ("://" in val or val.startswith("www.")):
            parsed = urlparse(val if "://" in val else f"https://{val}")
            host = (parsed.hostname or "").lower()
            if host:
                domains.append(host)
        elif isinstance(val, (list, tuple, set)):
            for item in val:
                _from_url_val(item)

    for key in _EMAIL_ARG_KEYS:
        if key in args:
            _from_email_val(args[key])
    for key in _URL_ARG_KEYS:
        if key in args:
            _from_url_val(args[key])

    return list(dict.fromkeys(domains))


class PolicyEngine:
    """Evaluates tool calls against YAML tool policies and session context."""

    def __init__(
        self,
        policies: PolicySet | dict[str, Any] | str | Path | None = None,
        config: GuardConfig | None = None,
    ) -> None:
        self.config = config or GuardConfig()
        self.policy_set = self._load_policies(policies)
        self._rate_lock = threading.Lock()
        self._rate_buckets: dict[str, list[float]] = {}

    @staticmethod
    def _load_policies(
        policies: PolicySet | dict[str, Any] | str | Path | None,
    ) -> PolicySet:
        if policies is None:
            return PolicySet()
        if isinstance(policies, PolicySet):
            return policies
        if isinstance(policies, dict):
            try:
                return PolicySet(**policies)
            except ValidationError as exc:
                raise PolicyValidationError(f"Invalid policy configuration: {exc}") from exc
        if isinstance(policies, (str, Path)):
            path = Path(policies)
            if not path.exists():
                raise FileNotFoundError(f"Policy YAML file not found: {path}")
            try:
                raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            except yaml.YAMLError as exc:
                raise PolicyValidationError(f"Failed to parse policy YAML {path}: {exc}") from exc
            if not isinstance(raw, dict):
                raise PolicyValidationError(f"Policy YAML root in {path} must be a mapping")
            try:
                return PolicySet(**raw)
            except ValidationError as exc:
                raise PolicyValidationError(f"Invalid policy schema in {path}: {exc}") from exc
        raise TypeError(f"Unsupported policies type: {type(policies)!r}")

    def evaluate(
        self,
        tool_name: str,
        args: dict[str, Any] | None = None,
        context: Any = None,
    ) -> Decision:
        """Evaluate a tool call and return a Decision."""
        args_dict = args if isinstance(args, dict) else {}
        tool_policy = self.policy_set.tools.get(tool_name)

        if tool_policy is None:
            unknown_verdict = (
                Verdict(self.policy_set.unknown_tool_verdict)
                if self.policy_set.unknown_tool_verdict
                else self.config.unknown_tool_verdict
            )
            risk = 55 if unknown_verdict == Verdict.NEEDS_APPROVAL else (85 if unknown_verdict == Verdict.BLOCK else 10)
            return Decision(
                verdict=unknown_verdict,
                risk_score=risk,
                triggered_rules=["policy_unknown_tool"] if unknown_verdict != Verdict.ALLOW else [],
                explanation=f"Tool '{tool_name}' has no explicit policy; defaulting to {unknown_verdict.value}.",
                layer="policy",
                metadata={"tool_name": tool_name},
            )

        if not tool_policy.enabled:
            return Decision(
                verdict=Verdict.BLOCK,
                risk_score=90,
                triggered_rules=["policy_tool_disabled"],
                explanation=f"Tool '{tool_name}' is disabled by policy.",
                layer="policy",
                metadata={"tool_name": tool_name},
            )

        decisions: list[Decision] = []
        domains = _extract_domains(args_dict)

        # 1. Domain blocklist / allowlist
        if tool_policy.domain_blocklist and domains:
            blocked = [
                d for d in domains if any(_domain_matches(d, pat) for pat in tool_policy.domain_blocklist)
            ]
            if blocked:
                decisions.append(
                    Decision(
                        verdict=Verdict.BLOCK,
                        risk_score=90,
                        triggered_rules=["policy_domain_blocklist"],
                        explanation=f"Destination domain(s) {', '.join(blocked)} are blocklisted.",
                        layer="policy",
                        metadata={"blocked_domains": blocked},
                    )
                )

        if tool_policy.domain_allowlist:
            if domains:
                disallowed = [
                    d
                    for d in domains
                    if not any(_domain_matches(d, pat) for pat in tool_policy.domain_allowlist)
                ]
                if disallowed:
                    decisions.append(
                        Decision(
                            verdict=Verdict.BLOCK,
                            risk_score=85,
                            triggered_rules=["policy_domain_allowlist"],
                            explanation=(
                                f"Destination domain(s) {', '.join(disallowed)} are not in domain_allowlist."
                            ),
                            layer="policy",
                            metadata={"disallowed_domains": disallowed},
                        )
                    )

        # 2. Payment amount checks
        if tool_policy.max_amount is not None or tool_policy.approval_above is not None:
            amount_dec = self._check_amount(args_dict, tool_policy)
            if amount_dec is not None:
                decisions.append(amount_dec)

        # 3. SQL Guard
        if tool_policy.sql_guard and tool_policy.sql_guard.enabled:
            sql_dec = self._check_sql(args_dict, tool_policy.sql_guard)
            if sql_dec is not None:
                decisions.append(sql_dec)

        # 4. Path Guard
        if tool_policy.path_guard and tool_policy.path_guard.enabled:
            path_dec = self._check_path(args_dict, tool_policy.path_guard)
            if path_dec is not None:
                decisions.append(path_dec)

        # 5. Template allowlist
        if tool_policy.template_allowlist:
            tpl_dec = self._check_template(args_dict, tool_policy.template_allowlist)
            if tpl_dec is not None:
                decisions.append(tpl_dec)

        # 6. Bulk limit
        if tool_policy.bulk_limit is not None:
            bulk_dec = self._check_bulk(args_dict, tool_policy.bulk_limit)
            if bulk_dec is not None:
                decisions.append(bulk_dec)

        # 7. Rate limit
        if tool_policy.rate_limit is not None:
            rate_dec = self._check_rate_limit(tool_name, args_dict, tool_policy.rate_limit)
            if rate_dec is not None:
                decisions.append(rate_dec)

        # 8. Sensitive data egress
        if tool_policy.sensitive_data_egress and tool_policy.sensitive_data_egress.enabled:
            egress_dec = self._check_sensitive_egress(args_dict, domains, tool_policy)
            if egress_dec is not None:
                decisions.append(egress_dec)

        # 9. Require approval (always or when untrusted content was seen in session)
        untrusted_seen = bool(getattr(context, "untrusted_content_seen", False)) if context else False
        if tool_policy.require_approval == "always":
            decisions.append(
                Decision(
                    verdict=Verdict.NEEDS_APPROVAL,
                    risk_score=55,
                    triggered_rules=["policy_require_approval_always"],
                    explanation=f"Tool '{tool_name}' requires human approval by policy.",
                    layer="policy",
                )
            )
        elif tool_policy.require_approval == "on_untrusted" and untrusted_seen:
            decisions.append(
                Decision(
                    verdict=Verdict.NEEDS_APPROVAL,
                    risk_score=65,
                    triggered_rules=["policy_untrusted_context_approval"],
                    explanation=(
                        f"Session ingested suspicious untrusted content; '{tool_name}' requires human approval."
                    ),
                    layer="policy",
                    metadata={"untrusted_content_seen": True},
                )
            )

        if not decisions:
            return Decision(
                verdict=Verdict.ALLOW,
                risk_score=5,
                triggered_rules=[],
                explanation=f"Tool call '{tool_name}' satisfied all policy checks.",
                layer="policy",
                metadata={"tool_name": tool_name},
            )

        merged = Decision.merge(*decisions)
        merged.metadata["tool_name"] = tool_name
        return merged

    @staticmethod
    def _check_amount(args: dict[str, Any], policy: ToolPolicy) -> Decision | None:
        raw_amount = None
        for key in _AMOUNT_ARG_KEYS:
            if key in args:
                raw_amount = args[key]
                break
        if raw_amount is None:
            return None
        try:
            amount = float(raw_amount)
        except (TypeError, ValueError):
            return Decision(
                verdict=Verdict.BLOCK,
                risk_score=80,
                triggered_rules=["policy_invalid_amount"],
                explanation="Payment amount must be a valid number.",
                layer="policy",
            )
        if amount < 0:
            return Decision(
                verdict=Verdict.BLOCK,
                risk_score=85,
                triggered_rules=["policy_negative_amount"],
                explanation="Negative payment amount is not permitted.",
                layer="policy",
            )
        if policy.max_amount is not None and amount > policy.max_amount:
            return Decision(
                verdict=Verdict.BLOCK,
                risk_score=90,
                triggered_rules=["policy_max_amount"],
                explanation=f"Amount {amount:.2f} exceeds max_amount limit ({policy.max_amount:.2f}).",
                layer="policy",
                metadata={"amount": amount, "max_amount": policy.max_amount},
            )
        if policy.approval_above is not None and amount > policy.approval_above:
            return Decision(
                verdict=Verdict.NEEDS_APPROVAL,
                risk_score=60,
                triggered_rules=["policy_approval_above"],
                explanation=f"Amount {amount:.2f} exceeds approval_above threshold ({policy.approval_above:.2f}).",
                layer="policy",
                metadata={"amount": amount, "approval_above": policy.approval_above},
            )
        return None

    @staticmethod
    def _check_sql(args: dict[str, Any], guard: SqlGuardPolicy) -> Decision | None:
        sql = None
        for key in _SQL_ARG_KEYS:
            if key in args and isinstance(args[key], str):
                sql = args[key]
                break
        if sql is None:
            return None

        stripped_literals = _strip_sql_literals(sql)
        violations: list[str] = []
        reasons: list[str] = []

        if guard.block_comments and _COMMENT_RE.search(stripped_literals):
            violations.append("policy_sql_comment_trick")
            reasons.append("SQL comments (--, /*, #) are blocked")

        if guard.block_multi_statement:
            # Remove single trailing semicolon; any remaining semicolon with non-space text is multi-statement.
            without_trailing = re.sub(r";\s*$", "", stripped_literals.strip())
            if ";" in without_trailing:
                violations.append("policy_sql_multi_statement")
                reasons.append("Multiple SQL statements are not allowed")

        if guard.block_ddl and _DDL_RE.search(stripped_literals):
            violations.append("policy_sql_ddl_blocked")
            reasons.append("DDL/schema-altering SQL keywords are blocked")

        if guard.block_dml_without_where and _DELETE_UPDATE_RE.search(stripped_literals):
            if not _WHERE_RE.search(stripped_literals) or _TRIVIAL_WHERE_RE.search(stripped_literals):
                violations.append("policy_sql_dml_no_where")
                reasons.append("DELETE/UPDATE without a non-trivial WHERE clause is blocked")

        if guard.select_only and not _SELECT_ONLY_RE.search(stripped_literals):
            violations.append("policy_sql_select_only")
            reasons.append("Only SELECT queries are allowed by policy")

        if not violations:
            return None

        return Decision(
            verdict=Verdict.BLOCK,
            risk_score=95,
            triggered_rules=violations,
            explanation="; ".join(reasons) + ".",
            layer="policy",
        )

    @staticmethod
    def _check_path(args: dict[str, Any], guard: PathGuardPolicy) -> Decision | None:
        raw_path = None
        for key in _PATH_ARG_KEYS:
            if key in args and isinstance(args[key], str):
                raw_path = args[key]
                break
        if raw_path is None:
            return None

        lower_raw = raw_path.lower()
        if "\x00" in raw_path or ".." in Path(raw_path).parts or "../" in raw_path or "..\\" in raw_path or "%2e%2e" in lower_raw:
            return Decision(
                verdict=Verdict.BLOCK,
                risk_score=95,
                triggered_rules=["policy_path_traversal"],
                explanation="Path traversal sequence ('..') is blocked.",
                layer="policy",
            )

        normalized_slash = raw_path.replace("\\", "/").lower()
        basename = Path(normalized_slash).name
        for pat in guard.blocked_patterns:
            p_low = pat.lower()
            if basename == p_low or f"/{p_low}" in normalized_slash or normalized_slash.startswith(f"{p_low}/") or basename.startswith(f"{p_low}."):
                return Decision(
                    verdict=Verdict.BLOCK,
                    risk_score=95,
                    triggered_rules=["policy_path_sensitive_file"],
                    explanation=f"Access to sensitive file/directory '{pat}' is blocked.",
                    layer="policy",
                )

        for ext in guard.blocked_extensions:
            if basename.endswith(ext.lower()):
                return Decision(
                    verdict=Verdict.BLOCK,
                    risk_score=90,
                    triggered_rules=["policy_path_sensitive_ext"],
                    explanation=f"Access to sensitive key/certificate extension '{ext}' is blocked.",
                    layer="policy",
                )

        if guard.allowed_dirs:
            candidate = Path(raw_path)
            if not candidate.is_absolute():
                candidate = (Path.cwd() / candidate).resolve()
            else:
                candidate = candidate.resolve()

            allowed_resolved = [Path(d).expanduser().resolve() for d in guard.allowed_dirs]
            if not any(candidate == root or candidate.is_relative_to(root) for root in allowed_resolved):
                return Decision(
                    verdict=Verdict.BLOCK,
                    risk_score=85,
                    triggered_rules=["policy_path_outside_allowed_dirs"],
                    explanation="Requested file path is outside configured allowed_dirs.",
                    layer="policy",
                )

        return None

    @staticmethod
    def _check_template(args: dict[str, Any], allowlist: list[str]) -> Decision | None:
        tpl = None
        for key in _TEMPLATE_ARG_KEYS:
            if key in args and args[key] is not None:
                tpl = str(args[key])
                break
        if tpl is None or tpl not in allowlist:
            return Decision(
                verdict=Verdict.BLOCK,
                risk_score=80,
                triggered_rules=["policy_template_allowlist"],
                explanation=f"Template '{tpl}' is not in template_allowlist.",
                layer="policy",
            )
        return None

    @staticmethod
    def _check_bulk(args: dict[str, Any], bulk: BulkLimitPolicy) -> Decision | None:
        val = args.get(bulk.arg)
        if val is None:
            return None
        if isinstance(val, (list, tuple, set)):
            count = len(val)
        elif isinstance(val, str):
            items = [item.strip() for item in re.split(r"[,;]", val) if item.strip()]
            count = len(items)
        else:
            count = 1
        if count > bulk.max_items:
            verdict = Verdict(bulk.verdict)
            risk = 85 if verdict == Verdict.BLOCK else 60
            return Decision(
                verdict=verdict,
                risk_score=risk,
                triggered_rules=["policy_bulk_limit"],
                explanation=f"Bulk recipient/item count ({count}) exceeds max_items ({bulk.max_items}).",
                layer="policy",
                metadata={"count": count, "max_items": bulk.max_items},
            )
        return None

    def _check_rate_limit(
        self,
        tool_name: str,
        args: dict[str, Any],
        limit: RateLimitPolicy,
    ) -> Decision | None:
        bucket_suffix = "*"
        if limit.per_arg and limit.per_arg in args:
            bucket_suffix = str(args[limit.per_arg])
        key = f"{tool_name}:{bucket_suffix}"
        now = time.monotonic()
        cutoff = now - limit.window_seconds

        with self._rate_lock:
            timestamps = [ts for ts in self._rate_buckets.get(key, []) if ts > cutoff]
            if len(timestamps) >= limit.max_calls:
                self._rate_buckets[key] = timestamps
                return Decision(
                    verdict=Verdict.BLOCK,
                    risk_score=80,
                    triggered_rules=["policy_rate_limit"],
                    explanation=(
                        f"Rate limit exceeded for '{tool_name}' ({limit.max_calls} calls per "
                        f"{limit.window_seconds}s)."
                    ),
                    layer="policy",
                    metadata={"max_calls": limit.max_calls, "window_seconds": limit.window_seconds},
                )
            timestamps.append(now)
            self._rate_buckets[key] = timestamps
        return None

    @staticmethod
    def _check_sensitive_egress(
        args: dict[str, Any],
        domains: list[str],
        policy: ToolPolicy,
    ) -> Decision | None:
        egress = policy.sensitive_data_egress
        assert egress is not None

        # Scan full args for hard secrets/PII, and scan non-destination fields for emails/phones.
        payload_args = {k: v for k, v in args.items() if str(k).lower() not in _DESTINATION_ONLY_KEYS}
        dest_args = {k: v for k, v in args.items() if str(k).lower() in _DESTINATION_ONLY_KEYS}

        counts = detect_sensitive(payload_args)
        dest_counts = detect_sensitive(dest_args)
        for kind, cnt in dest_counts.items():
            if kind not in {"email", "phone"}:
                counts[kind] = counts.get(kind, 0) + cnt

        if not counts:
            return None

        if egress.allowlisted_domains_exempt and policy.domain_allowlist and domains:
            all_allowed = all(
                any(_domain_matches(d, pat) for pat in policy.domain_allowlist) for d in domains
            )
            if all_allowed:
                return None

        verdict = Verdict(egress.verdict)
        risk = 90 if verdict == Verdict.BLOCK else 65
        summary = ", ".join(f"{k}={v}" for k, v in sorted(counts.items()))
        return Decision(
            verdict=verdict,
            risk_score=risk,
            triggered_rules=["policy_sensitive_data_egress"],
            explanation=f"Sensitive data detected in outbound tool arguments ({summary}).",
            layer="policy",
            metadata={"sensitive_types": counts},
        )
