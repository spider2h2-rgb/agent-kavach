# Changelog

All notable changes to AgentGuard (`agent-kavach`) are documented in this file.

## [0.2.0] - 2026-12-05

### Security & Defaults (Phase 1)
- Default `DJANGO_DEBUG` to `false`; require strong `DJANGO_SECRET_KEY` at startup when `DEBUG=false`.
- Fail closed on empty `AGENTGUARD_API_KEY` when `DEBUG=false` (`401`), and log loud warnings when `DEBUG=true`.
- Use constant-time `hmac.compare_digest` for `X-API-Key` validation.
- Enforce secure cookie (`SESSION_COOKIE_SECURE`, `CSRF_COOKIE_SECURE`), HSTS (`SECURE_HSTS_SECONDS=31536000`), `X-Frame-Options: DENY`, `nosniff`, and per-IP sliding-window rate limiting (`429` with `Retry-After`) on `/api/scan/*` and `/accounts/login/`.

### Testing & Coverage (Phase 2)
- Expanded unit and Django integration test suite covering every default rule ID, normalization path, policy guard, audit redaction across all 3 backends, Ollama fail-safe paths, and API/approval CSRF edges.
- Added CI coverage reporting (`pytest --cov=agentguard --cov=console --cov-fail-under=80`).

### Benchmark (Phase 3)
- Expanded `bench/dataset.json` to 320 synthetic defensive fixtures split into `dev` (160) and `held_out` (160) sets with paraphrased injections, indirect document payloads (HTML/email/PDF/JSON), multilingual inputs, and hard benign samples.
- Added reproducible `seed` support, precision/recall/F1, and per-category breakdown in `bench/bench.py` and `bench/results.md`.

### Detection Robustness (Phase 4)
- Added overlapping chunking (`chunk_size`, `chunk_overlap`) and explicit `max_input_chars` enforcement (`input_max_size_exceeded` -> `NEEDS_APPROVAL`) in `InputScanner`.
- Added `structured.py` extraction for recursive JSON strings, HTML attributes (`alt`, `title`, `aria-label`, `placeholder`, `data-*`), and Markdown link/image titles.
- Added `ScannerPlugin` ABC (`Guard.register_scanner()`), runtime `RuleEngine.register_rule()` / `register_heuristic()`, and strict `RuleFileSchema` validation on load.
- Added thread-safe LRU/TTL response caching in `OllamaClassifier` (never caching `failsafe` errors).

### Integration & Developer Experience (Phase 5)
- Added `OutputScanner`, multi-turn split-payload detection, `WebhookAlerter`, `AsyncGuard` (`scan_input`, `scan_output`, `check_tool_call`, `@protect`), CLI (`agentguard`), Docker stack, and OpenAI/Anthropic/MCP/LangChain adapters.
- Added Django console `/sessions/` timeline, `/policies/` live YAML validator + dry-run tester, and `/api/events/export` (CSV/JSON with formula neutralization).
- Added structured JSON event logging (`agentguard.events`), `.pre-commit-config.yaml`, strict `mypy` on `agentguard/`, `ruff` lint checks, and CI matrix (`3.11`, `3.12`, `3.13`).

## [0.1.0] - 2026-12-04
- Initial release of `agentguard` core library, `guardsite`/`console` Django dashboard, local Ollama second-layer classifier, YAML policies, audit redaction, and demo/benchmark commands.
