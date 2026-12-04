"""Management command to execute the AgentGuard detection benchmark."""

from __future__ import annotations

from django.core.management.base import BaseCommand

from bench.bench import run_benchmark


class Command(BaseCommand):
    help = "Run AgentGuard benchmark on bench/dataset.json and save bench/results.md."

    def handle(self, *args, **options) -> None:
        summary = run_benchmark()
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
