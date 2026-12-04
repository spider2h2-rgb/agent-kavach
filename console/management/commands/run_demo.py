"""Management command to run the offline AgentGuard demo and populate Django DB."""

from __future__ import annotations

from pathlib import Path

from django.conf import settings
from django.core.management.base import BaseCommand

from agentguard import Guard, GuardConfig
from console.audit_backend import DjangoAuditBackend
from examples.basic_agent import run_demo_agent


class Command(BaseCommand):
    help = "Run the offline AgentGuard demo agent and log events into the Django database."

    def add_arguments(self, parser) -> None:
        parser.add_argument(
            "--session-id",
            default="demo-session-1",
            help="Session ID recorded on audit events.",
        )

    def handle(self, *args, **options) -> None:
        policy_path = Path(settings.BASE_DIR) / "examples" / "policies.yaml"
        guard = Guard(
            config=GuardConfig.load(),
            policies=policy_path,
            audit=DjangoAuditBackend(),
        )
        trace = run_demo_agent(
            guard=guard,
            dry=True,
            session_id=options["session_id"],
            create_django_approval=True,
        )
        self.stdout.write(self.style.SUCCESS(f"Completed offline AgentGuard demo ({len(trace)} steps):"))
        for item in trace:
            self.stdout.write(
                f"  [{item['verdict']:14s}] risk={item['risk_score']:3d} | {item['step']} | {item['explanation']}"
            )
