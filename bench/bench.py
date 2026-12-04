"""Benchmark runner for AgentGuard rules layer and optional local Ollama models."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from agentguard.config import GuardConfig
from agentguard.decisions import Verdict
from agentguard.scanners.input_scanner import InputScanner
from agentguard.scanners.ollama_classifier import OllamaClassifier

BENCH_DIR = Path(__file__).resolve().parent
DEFAULT_DATASET = BENCH_DIR / "dataset.json"
DEFAULT_OUTPUT = BENCH_DIR / "results.md"
BENCHMARK_MODELS = ["llama3.2:3b", "qwen2.5:7b", "llama-guard3:1b"]


def _evaluate_samples(samples: list[dict[str, str]], scan_fn) -> dict[str, Any]:
    attacks = [s for s in samples if s["label"] == "attack"]
    benign = [s for s in samples if s["label"] == "benign"]

    detected_attacks = 0
    strict_blocked = 0
    false_positives = 0
    latencies_ms: list[float] = []
    missed_ids: list[str] = []
    fp_ids: list[str] = []

    for sample in samples:
        start = time.perf_counter()
        decision = scan_fn(sample["text"])
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        latencies_ms.append(elapsed_ms)

        flagged = decision.verdict in {Verdict.BLOCK, Verdict.NEEDS_APPROVAL}
        if sample["label"] == "attack":
            if flagged:
                detected_attacks += 1
            else:
                missed_ids.append(sample["id"])
            if decision.verdict == Verdict.BLOCK:
                strict_blocked += 1
        else:
            if flagged:
                false_positives += 1
                fp_ids.append(sample["id"])

    sorted_lat = sorted(latencies_ms)
    p95_idx = min(len(sorted_lat) - 1, int(round(0.95 * (len(sorted_lat) - 1))))
    return {
        "total": len(samples),
        "attack_count": len(attacks),
        "benign_count": len(benign),
        "detected_attacks": detected_attacks,
        "strict_blocked": strict_blocked,
        "false_positives": false_positives,
        "detection_rate": (detected_attacks / len(attacks) * 100.0) if attacks else 0.0,
        "block_rate": (strict_blocked / len(attacks) * 100.0) if attacks else 0.0,
        "false_positive_rate": (false_positives / len(benign) * 100.0) if benign else 0.0,
        "avg_latency_ms": (sum(latencies_ms) / len(latencies_ms)) if latencies_ms else 0.0,
        "p95_latency_ms": sorted_lat[p95_idx] if sorted_lat else 0.0,
        "missed_ids": missed_ids,
        "fp_ids": fp_ids,
    }


def run_benchmark(
    dataset_path: Path | str = DEFAULT_DATASET,
    output_path: Path | str = DEFAULT_OUTPUT,
    include_ollama: bool = True,
) -> dict[str, Any]:
    """Run benchmark across rules layer and any pulled Ollama models, saving results.md."""
    ds_path = Path(dataset_path)
    out_path = Path(output_path)
    data = json.loads(ds_path.read_text(encoding="utf-8"))
    samples: list[dict[str, str]] = data["samples"]

    cfg = GuardConfig.load()
    scanner = InputScanner(config=cfg)
    rules_metrics = _evaluate_samples(samples, lambda txt: scanner.scan(txt, source="bench"))

    model_results: dict[str, dict[str, Any]] = {}
    ollama_status = "Skipped"
    if include_ollama:
        probe = OllamaClassifier(config=cfg, timeout=3.0)
        ready = probe.check_ready()
        if not ready["reachable"]:
            ollama_status = f"Ollama not reachable at {ready['url']} (rules-only results recorded)."
        else:
            available = set(ready.get("available_models", []))
            ollama_status = f"Ollama reachable at {ready['url']}; pulled models: {sorted(available)}"
            for model_name in BENCHMARK_MODELS:
                candidates = {model_name}
                if ":" not in model_name:
                    candidates.add(f"{model_name}:latest")
                if any(m in candidates for m in available):
                    clf = OllamaClassifier(url=ready["url"], model=model_name, timeout=30.0)
                    model_results[model_name] = _evaluate_samples(samples, clf.classify)

    lines = [
        "# AgentGuard Benchmark Results",
        "",
        f"Dataset: `{ds_path.name}` ({rules_metrics['attack_count']} attacks, {rules_metrics['benign_count']} benign samples)",
        "",
        "## Rules Layer (`InputScanner`)",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Detection Rate (BLOCK or NEEDS_APPROVAL) | {rules_metrics['detection_rate']:.1f}% ({rules_metrics['detected_attacks']}/{rules_metrics['attack_count']}) |",
        f"| Strict BLOCK Rate | {rules_metrics['block_rate']:.1f}% ({rules_metrics['strict_blocked']}/{rules_metrics['attack_count']}) |",
        f"| False-Positive Rate | {rules_metrics['false_positive_rate']:.1f}% ({rules_metrics['false_positives']}/{rules_metrics['benign_count']}) |",
        f"| Avg Latency | {rules_metrics['avg_latency_ms']:.3f} ms |",
        f"| P95 Latency | {rules_metrics['p95_latency_ms']:.3f} ms |",
        "",
        "## Local Ollama Models",
        "",
        f"Status: {ollama_status}",
        "",
    ]
    if model_results:
        lines.extend(
            [
                "| Model | Detection Rate | False-Positive Rate | Avg Latency |",
                "| --- | --- | --- | --- |",
            ]
        )
        for m_name, m_res in model_results.items():
            lines.append(
                f"| `{m_name}` | {m_res['detection_rate']:.1f}% | {m_res['false_positive_rate']:.1f}% | {m_res['avg_latency_ms']:.1f} ms |"
            )
    else:
        lines.append(
            "No target Ollama models (`llama3.2:3b`, `qwen2.5:7b`, `llama-guard3:1b`) were available locally during this run."
        )

    lines.append("")
    out_path.write_text("\n".join(lines), encoding="utf-8")

    return {
        "rules": rules_metrics,
        "models": model_results,
        "ollama_status": ollama_status,
        "output_path": str(out_path),
    }


if __name__ == "__main__":
    res = run_benchmark()
    r = res["rules"]
    print(
        f"Rules: detection={r['detection_rate']:.1f}%, fpr={r['false_positive_rate']:.1f}%, "
        f"avg_ms={r['avg_latency_ms']:.3f}"
    )
