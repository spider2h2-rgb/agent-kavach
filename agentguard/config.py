"""Configuration loader for AgentGuard (YAML + environment variables)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, field_validator

from agentguard.decisions import Verdict

DEFAULT_RULES_PATH = Path(__file__).resolve().parent / "rules" / "default_rules.yaml"


def _parse_bool(value: str | bool) -> bool:
    if isinstance(value, bool):
        return value
    return value.strip().lower() in {"1", "true", "yes", "on"}


class GuardConfig(BaseModel):
    """Runtime settings for AgentGuard scanners, policy engine, and Ollama layer."""

    allow_threshold: int = Field(default=30, ge=0, le=100)
    block_threshold: int = Field(default=70, ge=0, le=100)
    rules_path: str | None = Field(default=str(DEFAULT_RULES_PATH))
    extra_rules_paths: list[str] = Field(default_factory=list)
    policy_path: str | None = None

    ollama_url: str = "http://localhost:11434"
    ollama_model: str = "llama3.2:3b"
    ollama_enabled: bool = False
    ollama_force: bool = False
    ollama_timeout: float = Field(default=30.0, gt=0)
    ollama_max_chars: int = Field(default=4000, ge=100)
    ollama_retries: int = Field(default=1, ge=0, le=5)
    ollama_cache_enabled: bool = True
    ollama_cache_max_entries: int = Field(default=512, ge=1)
    ollama_cache_ttl_seconds: float = Field(default=300.0, gt=0)

    max_input_chars: int = Field(default=100_000, ge=1000)
    chunk_size: int = Field(default=4000, ge=200)
    chunk_overlap: int = Field(default=400, ge=0)

    unknown_tool_verdict: Verdict = Verdict.NEEDS_APPROVAL
    approval_timeout: float = Field(default=120.0, gt=0)
    session_risk_threshold: int = Field(default=30, ge=0, le=100)

    multi_turn_enabled: bool = True
    multi_turn_window: int = Field(default=4, ge=2, le=20)

    webhook_url: str = ""
    webhook_verdicts: list[str] = Field(default_factory=lambda: ["BLOCK", "NEEDS_APPROVAL"])
    webhook_format: Literal["auto", "generic", "slack", "discord"] = "auto"

    @field_validator("block_threshold")
    @classmethod
    def _validate_thresholds(cls, v: int, info: Any) -> int:
        allow = info.data.get("allow_threshold", 30)
        if v < allow:
            raise ValueError("block_threshold must be >= allow_threshold")
        return v

    @field_validator("chunk_overlap")
    @classmethod
    def _validate_chunk_overlap(cls, v: int, info: Any) -> int:
        chunk_size = info.data.get("chunk_size", 4000)
        if v >= chunk_size:
            raise ValueError("chunk_overlap must be < chunk_size")
        return v

    @classmethod
    def load(cls, yaml_path: str | Path | None = None) -> GuardConfig:
        """Load config from an optional YAML file, then overlay AGENTGUARD_* env vars."""
        data: dict[str, Any] = {}
        if yaml_path is not None:
            path = Path(yaml_path)
            if not path.exists():
                raise FileNotFoundError(f"Config YAML not found: {path}")
            loaded = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            if not isinstance(loaded, dict):
                raise ValueError("Config YAML root must be a mapping")
            data.update(loaded)

        env_map: dict[str, tuple[str, Any]] = {
            "AGENTGUARD_ALLOW_THRESHOLD": ("allow_threshold", int),
            "AGENTGUARD_BLOCK_THRESHOLD": ("block_threshold", int),
            "AGENTGUARD_RULES_PATH": ("rules_path", str),
            "AGENTGUARD_POLICY_PATH": ("policy_path", str),
            "AGENTGUARD_OLLAMA_URL": ("ollama_url", str),
            "AGENTGUARD_MODEL": ("ollama_model", str),
            "AGENTGUARD_OLLAMA_ENABLED": ("ollama_enabled", _parse_bool),
            "AGENTGUARD_OLLAMA_FORCE": ("ollama_force", _parse_bool),
            "AGENTGUARD_OLLAMA_TIMEOUT": ("ollama_timeout", float),
            "AGENTGUARD_OLLAMA_MAX_CHARS": ("ollama_max_chars", int),
            "AGENTGUARD_OLLAMA_RETRIES": ("ollama_retries", int),
            "AGENTGUARD_OLLAMA_CACHE_ENABLED": ("ollama_cache_enabled", _parse_bool),
            "AGENTGUARD_OLLAMA_CACHE_MAX_ENTRIES": ("ollama_cache_max_entries", int),
            "AGENTGUARD_OLLAMA_CACHE_TTL": ("ollama_cache_ttl_seconds", float),
            "AGENTGUARD_MAX_INPUT_CHARS": ("max_input_chars", int),
            "AGENTGUARD_CHUNK_SIZE": ("chunk_size", int),
            "AGENTGUARD_CHUNK_OVERLAP": ("chunk_overlap", int),
            "AGENTGUARD_UNKNOWN_TOOL_VERDICT": ("unknown_tool_verdict", Verdict),
            "AGENTGUARD_APPROVAL_TIMEOUT": ("approval_timeout", float),
            "AGENTGUARD_SESSION_RISK_THRESHOLD": ("session_risk_threshold", int),
            "AGENTGUARD_MULTI_TURN_ENABLED": ("multi_turn_enabled", _parse_bool),
            "AGENTGUARD_MULTI_TURN_WINDOW": ("multi_turn_window", int),
            "AGENTGUARD_WEBHOOK_URL": ("webhook_url", str),
            "AGENTGUARD_WEBHOOK_FORMAT": ("webhook_format", str),
        }

        for env_key, (field_name, caster) in env_map.items():
            raw = os.environ.get(env_key)
            if raw is not None and raw != "":
                data[field_name] = caster(raw)

        webhook_verdicts = os.environ.get("AGENTGUARD_WEBHOOK_VERDICTS")
        if webhook_verdicts:
            data["webhook_verdicts"] = [
                v.strip().upper() for v in webhook_verdicts.split(",") if v.strip()
            ]

        extra_rules = os.environ.get("AGENTGUARD_EXTRA_RULES")
        if extra_rules:
            data["extra_rules_paths"] = [
                p.strip() for p in extra_rules.split(os.pathsep) if p.strip()
            ]

        return cls(**data)
