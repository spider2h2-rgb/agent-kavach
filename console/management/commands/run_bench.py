"""Management command to execute the AgentGuard detection benchmark."""

from __future__ import annotations

from django.core.management.base import BaseCommand, CommandParser

from bench.bench import DEFAULT_OUTPUT, run_benchmark


class Command(BaseCommand):
    help = "Run AgentGuard benchmark on bench/dataset.json and save bench/results.md."

    def add_arguments(self, parser: CommandParser) -> None:
        parser.add_argument(
            "--no-ollama",
            action="store_true",
            default=False,
            help="Skip local Ollama model evaluation (rules layer only).",
        )
        parser.add_argument(
            "--seed",
            type=int,
            default=42,
            help="Random seed for reproducible ordering.",
        )
        parser.add_argument(
            "--output",
            type=str,
            default=str(DEFAULT_OUTPUT),
            help="Output markdown path for benchmark report.",
        )

    def handle(self, *args, **options) -> None:
        summary = run_benchmark(
            output_path=options["output"],
            include_ollama=not options["no_ollama"],
            seed=options["seed"],
        )
        rules = summary["rules"]
        self.stdout.write(
            self.style.SUCCESS(
                f"Rules Layer ({rules['total']} samples): "
                f"detection_rate={rules['detection_rate']:.1f}%, "
                f"false_positive_rate={rules['false_positive_rate']:.1f}%, "
                f"avg_latency_ms={rules['avg_latency_ms']:.3f}"
            )
        )
        self.stdout.write(f"Saved full report to {summary['output_path']}")
