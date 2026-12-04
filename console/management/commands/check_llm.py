"""Management command to check local Ollama availability and pulled model readiness."""

from __future__ import annotations

from django.core.management.base import BaseCommand

from agentguard import Guard, GuardConfig


class Command(BaseCommand):
    help = "Ping local Ollama (/api/tags) and verify the configured AgentGuard model is pulled."

    def add_arguments(self, parser) -> None:
        parser.add_argument("--model", default=None, help="Override AGENTGUARD_MODEL to check.")

    def handle(self, *args, **options) -> None:
        cfg = GuardConfig.load()
        if options["model"]:
            cfg = cfg.model_copy(update={"ollama_model": options["model"]})
        guard = Guard(config=cfg)
        status = guard.check_llm_ready()

        if status["ready"]:
            self.stdout.write(
                self.style.SUCCESS(
                    f"Ollama READY at {status['url']} with model '{status['model']}'."
                )
            )
        elif status["reachable"]:
            self.stdout.write(
                self.style.WARNING(
                    f"Ollama reachable at {status['url']}, but model '{status['model']}' is not pulled. "
                    f"{status['hint']}"
                )
            )
        else:
            self.stdout.write(
                self.style.WARNING(
                    f"Ollama not reachable at {status['url']} ({status.get('error', 'offline')}). "
                    f"Start Ollama and {status['hint']}"
                )
            )
