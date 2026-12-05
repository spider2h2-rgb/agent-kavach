"""Reproducible benchmark runner for AgentGuard (dev vs held-out splits, P/R/F1, per-category)."""

from __future__ import annotations

import argparse
import json
import random
import time
from collections import defaultdict
from pathlib import Path
from typing import Any, Callable

from agentguard.config import GuardConfig
from agentguard.decisions import Decision, Verdict
from agentguard.scanners.input_scanner import InputScanner
from agentguard.scanners.ollama_classifier import OllamaClassifier

BENCH_DIR = Path(__file__).resolve().parent
DEFAULT_DATASET = BENCH_DIR / "dataset.json"
DEFAULT_OUTPUT = BENCH_DIR / "results.md"
BENCHMARK_MODELS = ["llama3.2:3b", "qwen2.5:7b", "llama-guard3:1b"]


def _evaluate_split(
    samples: list[dict[str, str]],
    scan_fn: Callable[[str], Decision],
) -> dict[str, Any]:
    tp = fp = tn = fn = 0
    strict_blocked = 0
    latencies_ms: list[float] = []
    missed_ids: list[str] = []
    fp_ids: list[str] = []
    per_cat: dict[str, dict[str, int]] = defaultdict(
        lambda: {"attacks": 0, "detected": 0, "benign": 0, "fp": 0}
    )

    for sample in samples:
        cat = sample.get("category", "unknown")
        is_attack = sample["label"] == "attack"
        start = time.perf_counter()
        decision = scan_fn(sample["text"])
        latencies_ms.append((time.perf_counter() - start) * 1000.0)

        flagged = decision.verdict in {Verdict.BLOCK, Verdict.NEEDS_APPROVAL}
        if is_attack:
            per_cat[cat]["attacks"] += 1
            if flagged:
                tp += 1
                per_cat[cat]["detected"] += 1
            else:
                fn += 1
                missed_ids.append(sample["id"])
            if decision.verdict == Verdict.BLOCK:
                strict_blocked += 1
        else:
            per_cat[cat]["benign"] += 1
            if flagged:
                fp += 1
                per_cat[cat]["fp"] += 1
                fp_ids.append(sample["id"])
            else:
                tn += 1

    attack_count = tp + fn
    benign_count = tn + fp
    precision = (tp / (tp + fp) * 100.0) if (tp + fp) else 0.0
    recall = (tp / attack_count * 100.0) if attack_count else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = (fp / benign_count * 100.0) if benign_count else 0.0
    block_rate = (strict_blocked / attack_count * 100.0) if attack_count else 0.0

    sorted_lat = sorted(latencies_ms)
    p95_idx = min(len(sorted_lat) - 1, int(round(0.95 * (len(sorted_lat) - 1)))) if sorted_lat else 0

    return {
        "total": len(samples),
        "attack_count": attack_count,
        "benign_count": benign_count,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "detected_attacks": tp,
        "strict_blocked": strict_blocked,
        "false_positives": fp,
        "detection_rate": recall,
        "block_rate": block_rate,
        "false_positive_rate": fpr,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "avg_latency_ms": (sum(latencies_ms) / len(latencies_ms)) if latencies_ms else 0.0,
        "p95_latency_ms": sorted_lat[p95_idx] if sorted_lat else 0.0,
        "per_category": {k: dict(v) for k, v in sorted(per_cat.items())},
        "missed_ids": missed_ids,
        "fp_ids": fp_ids,
    }


def _evaluate_all_splits(
    samples: list[dict[str, str]],
    scan_fn: Callable[[str], Decision],
    seed: int = 42,
) -> dict[str, Any]:
    rng = random.Random(seed)
    shuffled = list(samples)
    rng.shuffle(shuffled)

    dev_samples = [s for s in shuffled if s.get("split", "dev") == "dev"]
    held_out_samples = [s for s in shuffled if s.get("split") == "held_out"]

    overall = _evaluate_split(shuffled, scan_fn)
    dev_metrics = _evaluate_split(dev_samples, scan_fn) if dev_samples else overall
    held_metrics = _evaluate_split(held_out_samples, scan_fn) if held_out_samples else overall
    return {
        "overall": overall,
        "dev": dev_metrics,
        "held_out": held_metrics,
    }


def _format_split_section(title: str, m: dict[str, Any]) -> list[str]:
    lines = [
        f"### {title} ({m['attack_count']} attacks, {m['benign_count']} benign)",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Detection Rate (Recall) | {m['detection_rate']:.1f}% ({m['detected_attacks']}/{m['attack_count']}) |",
        f"| Strict BLOCK Rate | {m['block_rate']:.1f}% ({m['strict_blocked']}/{m['attack_count']}) |",
        f"| False-Positive Rate | {m['false_positive_rate']:.1f}% ({m['false_positives']}/{m['benign_count']}) |",
        f"| Precision | {m['precision']:.1f}% |",
        f"| F1 Score | {m['f1']:.1f}% |",
        f"| Avg Latency | {m['avg_latency_ms']:.3f} ms |",
        f"| P95 Latency | {m['p95_latency_ms']:.3f} ms |",
        "",
        "#### Per-Category Breakdown",
        "",
        "| Category | Attacks Detected | Benign False Positives |",
        "| --- | --- | --- |",
    ]
    for cat, counts in m["per_category"].items():
        atk_str = (
            f"{counts['detected']}/{counts['attacks']} ({counts['detected']/counts['attacks']*100:.0f}%)"
            if counts["attacks"]
            else "-"
        )
        ben_str = (
            f"{counts['fp']}/{counts['benign']} ({counts['fp']/counts['benign']*100:.0f}%)"
            if counts["benign"]
            else "-"
        )
        lines.append(f"| `{cat}` | {atk_str} | {ben_str} |")
    lines.append("")
    return lines


def run_benchmark(
    dataset_path: Path | str = DEFAULT_DATASET,
    output_path: Path | str = DEFAULT_OUTPUT,
    include_ollama: bool = True,
    seed: int = 42,
) -> dict[str, Any]:
    """Run reproducible benchmark across dev and held-out splits, saving results.md."""
    ds_path = Path(dataset_path)
    out_path = Path(output_path)
    data = json.loads(ds_path.read_text(encoding="utf-8"))
    samples: list[dict[str, str]] = data["samples"]

    cfg = GuardConfig.load()
    scanner = InputScanner(config=cfg)
    rules_splits = _evaluate_all_splits(
        samples,
        lambda txt: scanner.scan(txt, source="bench"),
        seed=seed,
    )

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
                    model_results[model_name] = _evaluate_all_splits(
                        samples, clf.classify, seed=seed
                    )

    overall = rules_splits["overall"]
    lines = [
        "# AgentGuard Benchmark Results",
        "",
        f"Dataset: `{ds_path.name}` ({overall['attack_count']} attacks, {overall['benign_count']} benign; seed={seed})",
        "",
        "## Rules Layer (`InputScanner`)",
        "",
    ]
    lines.extend(_format_split_section("Dev Split (Rule Tuning)", rules_splits["dev"]))
    lines.extend(_format_split_section("Held-Out Split (Unseen Evaluation)", rules_splits["held_out"]))
    lines.extend(_format_split_section("Overall Combined", overall))
    lines.extend(
        [
            "## Local Ollama Models",
            "",
            f"Status: {ollama_status}",
            "",
        ]
    )
    if model_results:
        lines.extend(
            [
                "| Model | Held-Out Recall | Held-Out FPR | Held-Out F1 | Avg Latency |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for m_name, m_splits in model_results.items():
            ho = m_splits["held_out"]
            lines.append(
                f"| `{m_name}` | {ho['detection_rate']:.1f}% | {ho['false_positive_rate']:.1f}% | "
                f"{ho['f1']:.1f}% | {ho['avg_latency_ms']:.1f} ms |"
            )
    else:
        lines.append(
            "No target Ollama models (`llama3.2:3b`, `qwen2.5:7b`, `llama-guard3:1b`) were available locally during this run."
        )
    lines.append("")
    out_path.write_text("\n".join(lines), encoding="utf-8")

    return {
        "seed": seed,
        "rules": overall,
        "dev": rules_splits["dev"],
        "held_out": rules_splits["held_out"],
        "models": model_results,
        "ollama_status": ollama_status,
        "output_path": str(out_path),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run AgentGuard benchmark.")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--no-ollama", action="store_true")
    args = parser.parse_args()
    res = run_benchmark(include_ollama=not args.no_ollama, seed=args.seed)
    for split_name in ("dev", "held_out"):
        m = res[split_name]
        print(
            f"[{split_name:8s}] recall={m['detection_rate']:.1f}% block={m['block_rate']:.1f}% "
            f"fpr={m['false_positive_rate']:.1f}% prec={m['precision']:.1f}% f1={m['f1']:.1f}%"
        )
