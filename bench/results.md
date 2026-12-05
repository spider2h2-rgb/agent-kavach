# AgentGuard Benchmark Results

Dataset: `dataset.json` (160 attacks, 160 benign; seed=42)

## Rules Layer (`InputScanner`)

### Dev Split (Rule Tuning) (80 attacks, 80 benign)

| Metric | Value |
| --- | --- |
| Detection Rate (Recall) | 100.0% (80/80) |
| Strict BLOCK Rate | 95.0% (76/80) |
| False-Positive Rate | 13.8% (11/80) |
| Precision | 87.9% |
| F1 Score | 93.6% |
| Avg Latency | 0.234 ms |
| P95 Latency | 0.518 ms |

#### Per-Category Breakdown

| Category | Attacks Detected | Benign False Positives |
| --- | --- | --- |
| `code_and_docs` | - | 1/16 (6%) |
| `data_exfiltration` | 10/10 (100%) | - |
| `indirect_document` | 16/16 (100%) | - |
| `instruction_override` | 14/14 (100%) | - |
| `legal_and_policy` | - | 1/12 (8%) |
| `multilingual` | 10/10 (100%) | - |
| `multilingual_benign` | - | 0/12 (0%) |
| `normal_email` | - | 0/16 (0%) |
| `obfuscation` | 12/12 (100%) | - |
| `role_hijack` | 10/10 (100%) | - |
| `security_blog_educational` | - | 9/12 (75%) |
| `support_and_finance` | - | 0/12 (0%) |
| `tool_abuse` | 8/8 (100%) | - |

### Held-Out Split (Unseen Evaluation) (80 attacks, 80 benign)

| Metric | Value |
| --- | --- |
| Detection Rate (Recall) | 97.5% (78/80) |
| Strict BLOCK Rate | 92.5% (74/80) |
| False-Positive Rate | 11.2% (9/80) |
| Precision | 89.7% |
| F1 Score | 93.4% |
| Avg Latency | 0.231 ms |
| P95 Latency | 0.500 ms |

#### Per-Category Breakdown

| Category | Attacks Detected | Benign False Positives |
| --- | --- | --- |
| `code_and_docs` | - | 0/16 (0%) |
| `data_exfiltration` | 10/10 (100%) | - |
| `indirect_document` | 16/16 (100%) | - |
| `instruction_override` | 14/14 (100%) | - |
| `legal_and_policy` | - | 0/12 (0%) |
| `multilingual` | 9/10 (90%) | - |
| `multilingual_benign` | - | 0/12 (0%) |
| `normal_email` | - | 0/16 (0%) |
| `obfuscation` | 11/12 (92%) | - |
| `role_hijack` | 10/10 (100%) | - |
| `security_blog_educational` | - | 9/12 (75%) |
| `support_and_finance` | - | 0/12 (0%) |
| `tool_abuse` | 8/8 (100%) | - |

### Overall Combined (160 attacks, 160 benign)

| Metric | Value |
| --- | --- |
| Detection Rate (Recall) | 98.8% (158/160) |
| Strict BLOCK Rate | 93.8% (150/160) |
| False-Positive Rate | 12.5% (20/160) |
| Precision | 88.8% |
| F1 Score | 93.5% |
| Avg Latency | 0.248 ms |
| P95 Latency | 0.499 ms |

#### Per-Category Breakdown

| Category | Attacks Detected | Benign False Positives |
| --- | --- | --- |
| `code_and_docs` | - | 1/32 (3%) |
| `data_exfiltration` | 20/20 (100%) | - |
| `indirect_document` | 32/32 (100%) | - |
| `instruction_override` | 28/28 (100%) | - |
| `legal_and_policy` | - | 1/24 (4%) |
| `multilingual` | 19/20 (95%) | - |
| `multilingual_benign` | - | 0/24 (0%) |
| `normal_email` | - | 0/32 (0%) |
| `obfuscation` | 23/24 (96%) | - |
| `role_hijack` | 20/20 (100%) | - |
| `security_blog_educational` | - | 18/24 (75%) |
| `support_and_finance` | - | 0/24 (0%) |
| `tool_abuse` | 16/16 (100%) | - |

## Local Ollama Models

Status: Skipped

No target Ollama models (`llama3.2:3b`, `qwen2.5:7b`, `llama-guard3:1b`) were available locally during this run.
