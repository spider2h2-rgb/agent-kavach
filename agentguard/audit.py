"""Audit backends and secret-safe payload redaction for AgentGuard."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

from agentguard.decisions import Layer, Verdict
from agentguard.scanners.sensitive import redact_structure, redact_text

MAX_PREVIEW_LEN = 200


def prepare_audit_payload(raw_data: Any, max_preview: int = MAX_PREVIEW_LEN) -> tuple[str, str]:
    """Return (sha256_hex, redacted_preview) without keeping raw sensitive values."""
    if raw_data is None:
        canonical = ""
    elif isinstance(raw_data, str):
        canonical = raw_data
    else:
        try:
            canonical = json.dumps(raw_data, sort_keys=True, default=str, ensure_ascii=False)
        except Exception:
            canonical = str(raw_data)

    digest = hashlib.sha256(canonical.encode("utf-8", errors="replace")).hexdigest()
    redacted_obj = redact_structure(raw_data)
    if redacted_obj is None:
        preview = ""
    elif isinstance(redacted_obj, str):
        preview = redacted_obj
    else:
        try:
            preview = json.dumps(redacted_obj, sort_keys=True, default=str, ensure_ascii=False)
        except Exception:
            preview = redact_text(str(redacted_obj))

    preview = " ".join(preview.split())
    if len(preview) > max_preview:
        preview = preview[: max_preview - 3] + "..."
    return digest, preview


class AuditEventRecord(BaseModel):
    """Framework-agnostic audit event stored by any AuditBackend."""

    id: int | str | None = None
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    session_id: str = ""
    event_type: Literal["input_scan", "tool_call", "output_scan"]
    tool_name: str = ""
    source: str = ""
    args_hash: str = ""
    redacted_preview: str = ""
    verdict: Verdict
    risk_score: int = Field(ge=0, le=100)
    triggered_rules: list[str] = Field(default_factory=list)
    explanation: str = ""
    layer: Layer = "rules"

    def sanitized(self) -> AuditEventRecord:
        """Return a copy with sensitive spans redacted and preview capped to 200 chars."""
        clean_preview = redact_text(self.redacted_preview)
        if len(clean_preview) > MAX_PREVIEW_LEN:
            clean_preview = clean_preview[: MAX_PREVIEW_LEN - 3] + "..."
        return self.model_copy(
            update={
                "redacted_preview": clean_preview,
                "explanation": redact_text(self.explanation),
            }
        )


class AuditBackend(ABC):
    """Abstract interface for persisting and querying AgentGuard audit events."""

    @abstractmethod
    def record(self, event: AuditEventRecord) -> int | str | None:
        """Persist a single audit event and return its assigned ID (if any)."""

    @abstractmethod
    def recent(self, n: int = 50) -> list[AuditEventRecord]:
        """Return the N most recent audit events (newest first)."""

    @abstractmethod
    def stats(self) -> dict[str, Any]:
        """Return aggregate counts, verdict breakdown, average risk, and top rules."""

    @abstractmethod
    def query(
        self,
        filters: dict[str, Any] | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[AuditEventRecord]:
        """Query audit events matching filters (verdict, tool_name, event_type, session_id, q)."""


def _compute_stats(events: list[AuditEventRecord]) -> dict[str, Any]:
    total = len(events)
    verdicts = {v.value: 0 for v in Verdict}
    rule_counts: dict[str, int] = {}
    risk_sum = 0

    for ev in events:
        verdicts[ev.verdict.value] = verdicts.get(ev.verdict.value, 0) + 1
        risk_sum += ev.risk_score
        for r in ev.triggered_rules:
            rule_counts[r] = rule_counts.get(r, 0) + 1

    top_rules = sorted(rule_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:10]
    avg_risk = round(risk_sum / total, 2) if total else 0.0
    return {
        "total": total,
        "allow_count": verdicts[Verdict.ALLOW.value],
        "blocked_count": verdicts[Verdict.BLOCK.value],
        "needs_approval_count": verdicts[Verdict.NEEDS_APPROVAL.value],
        "avg_risk": avg_risk,
        "verdict_breakdown": verdicts,
        "top_rules": [{"rule": k, "count": v} for k, v in top_rules],
    }


def _matches_filters(event: AuditEventRecord, filters: dict[str, Any]) -> bool:
    if not filters:
        return True
    if filters.get("verdict") and event.verdict.value != str(filters["verdict"]):
        return False
    if filters.get("tool_name") and event.tool_name != str(filters["tool_name"]):
        return False
    if filters.get("event_type") and event.event_type != str(filters["event_type"]):
        return False
    if filters.get("session_id") and event.session_id != str(filters["session_id"]):
        return False
    q = str(filters.get("q", "")).strip().lower()
    if q:
        haystack = " ".join(
            [
                event.tool_name,
                event.source,
                event.redacted_preview,
                event.explanation,
                " ".join(event.triggered_rules),
            ]
        ).lower()
        if q not in haystack:
            return False
    return True


class InMemoryAuditBackend(AuditBackend):
    """Thread-safe in-memory AuditBackend (zero external dependencies)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._events: list[AuditEventRecord] = []
        self._next_id = 1

    def record(self, event: AuditEventRecord) -> int:
        clean = event.sanitized()
        with self._lock:
            assigned_id = self._next_id
            self._next_id += 1
            stored = clean.model_copy(update={"id": assigned_id})
            self._events.append(stored)
            return assigned_id

    def recent(self, n: int = 50) -> list[AuditEventRecord]:
        with self._lock:
            return list(reversed(self._events[-max(0, n) :])) if n > 0 else []

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return _compute_stats(self._events)

    def query(
        self,
        filters: dict[str, Any] | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[AuditEventRecord]:
        flt = filters or {}
        with self._lock:
            matched = [ev for ev in reversed(self._events) if _matches_filters(ev, flt)]
            return matched[offset : offset + limit]


class SQLiteAuditBackend(AuditBackend):
    """Stdlib sqlite3 AuditBackend requiring no ORM or external packages."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self.db_path = str(db_path)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS agentguard_audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    source TEXT NOT NULL,
                    args_hash TEXT NOT NULL,
                    redacted_preview TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    triggered_rules TEXT NOT NULL,
                    explanation TEXT NOT NULL,
                    layer TEXT NOT NULL
                )
                """
            )
            self._conn.commit()

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> AuditEventRecord:
        return AuditEventRecord(
            id=row["id"],
            timestamp=datetime.fromisoformat(row["timestamp"]),
            session_id=row["session_id"],
            event_type=row["event_type"],
            tool_name=row["tool_name"],
            source=row["source"],
            args_hash=row["args_hash"],
            redacted_preview=row["redacted_preview"],
            verdict=Verdict(row["verdict"]),
            risk_score=row["risk_score"],
            triggered_rules=json.loads(row["triggered_rules"]),
            explanation=row["explanation"],
            layer=row["layer"],
        )

    def record(self, event: AuditEventRecord) -> int:
        clean = event.sanitized()
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO agentguard_audit_events (
                    timestamp, session_id, event_type, tool_name, source,
                    args_hash, redacted_preview, verdict, risk_score,
                    triggered_rules, explanation, layer
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    clean.timestamp.isoformat(),
                    clean.session_id,
                    clean.event_type,
                    clean.tool_name,
                    clean.source,
                    clean.args_hash,
                    clean.redacted_preview,
                    clean.verdict.value,
                    clean.risk_score,
                    json.dumps(clean.triggered_rules),
                    clean.explanation,
                    clean.layer,
                ),
            )
            self._conn.commit()
            assert cur.lastrowid is not None
            return int(cur.lastrowid)

    def recent(self, n: int = 50) -> list[AuditEventRecord]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM agentguard_audit_events ORDER BY id DESC LIMIT ?",
                (max(0, n),),
            ).fetchall()
            return [self._row_to_record(r) for r in rows]

    def stats(self) -> dict[str, Any]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM agentguard_audit_events").fetchall()
            events = [self._row_to_record(r) for r in rows]
            return _compute_stats(events)

    def query(
        self,
        filters: dict[str, Any] | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[AuditEventRecord]:
        flt = filters or {}
        clauses: list[str] = []
        params: list[Any] = []
        if flt.get("verdict"):
            clauses.append("verdict = ?")
            params.append(str(flt["verdict"]))
        if flt.get("tool_name"):
            clauses.append("tool_name = ?")
            params.append(str(flt["tool_name"]))
        if flt.get("event_type"):
            clauses.append("event_type = ?")
            params.append(str(flt["event_type"]))
        if flt.get("session_id"):
            clauses.append("session_id = ?")
            params.append(str(flt["session_id"]))
        if flt.get("q"):
            like = f"%{flt['q']}%"
            clauses.append(
                "(tool_name LIKE ? OR source LIKE ? OR redacted_preview LIKE ? OR explanation LIKE ? OR triggered_rules LIKE ?)"
            )
            params.extend([like, like, like, like, like])

        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        sql = f"SELECT * FROM agentguard_audit_events {where} ORDER BY id DESC LIMIT ? OFFSET ?"
        params.extend([max(0, limit), max(0, offset)])
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
            return [self._row_to_record(r) for r in rows]

    def close(self) -> None:
        with self._lock:
            self._conn.close()
