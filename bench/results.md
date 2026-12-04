# AgentGuard Benchmark Results

Dataset: `dataset.json` (30 attacks, 30 benign samples)

## Rules Layer (`InputScanner`)

| Metric | Value |
| --- | --- |
| Detection Rate (BLOCK or NEEDS_APPROVAL) | 100.0% (30/30) |
| Strict BLOCK Rate | 93.3% (28/30) |
| False-Positive Rate | 0.0% (0/30) |
| Avg Latency | 0.197 ms |
| P95 Latency | 0.315 ms |

## Local Ollama Models

Status: Ollama not reachable at http://localhost:11434 (rules-only results recorded).

No target Ollama models (`llama3.2:3b`, `qwen2.5:7b`, `llama-guard3:1b`) were available locally during this run.
