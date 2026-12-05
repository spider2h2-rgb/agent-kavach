"""Pluggable scanner interface for custom user-registered detectors."""

from __future__ import annotations

from abc import ABC, abstractmethod

from agentguard.decisions import Decision


class ScannerPlugin(ABC):
    """Abstract plugin interface for custom AgentGuard input scanners."""

    name: str = "custom_plugin"

    @abstractmethod
    def scan(self, text: str, source: str = "unknown") -> Decision | None:
        """Inspect text and optionally return a Decision (return None to abstain)."""
