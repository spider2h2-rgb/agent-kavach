# Security Policy

## Scope & Defensive Design

**AgentGuard** is strictly a defensive guardrail library and monitoring console designed to protect AI agents you own or are authorized to secure. Attack strings in `tests/` and `bench/` are synthetic test fixtures used exclusively for detection verification.

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` (`main`) | Yes |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for sensitive security vulnerabilities.

1. Use GitHub **Private Vulnerability Reporting** ("Security" -> "Advisories" -> "Report a vulnerability") on this repository, or contact the maintainer privately.
2. Include steps to reproduce, affected version/file, and suggested remediation if available.
3. We aim to acknowledge reports within 48 hours and release a fix promptly.

## Production Hardening Checklist

- Set `DJANGO_DEBUG=false` and a cryptographically random `DJANGO_SECRET_KEY`.
- Set `DJANGO_ALLOWED_HOSTS` explicitly to your domain(s).
- Set a strong `AGENTGUARD_API_KEY` so `/api/*` endpoints require `X-API-Key` authentication.
- Serve the console behind HTTPS (`SESSION_COOKIE_SECURE` and `CSRF_COOKIE_SECURE` auto-enable when `DEBUG=False`).
- Apply defense in depth: least-privilege database/API credentials, human approvals for sensitive actions, and OS/network sandboxing.
