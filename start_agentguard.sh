gk#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
export DJANGO_DEBUG="${DJANGO_DEBUG:-true}"

if [ ! -x "venv/bin/python" ]; then
  echo "[AgentGuard] Creating virtual environment..."
  python3 -m venv venv
  echo "[AgentGuard] Installing dependencies..."
  venv/bin/python -m pip install -e ".[django]"
fi

echo "[AgentGuard] Initializing database and local console..."
venv/bin/python manage.py bootstrap_local

echo "[AgentGuard] Starting server at http://127.0.0.1:8000/"
if command -v xdg-open >/dev/null 2>&1; then
  (sleep 2 && xdg-open "http://127.0.0.1:8000/" >/dev/null 2>&1) &
elif command -v open >/dev/null 2>&1; then
  (sleep 2 && open "http://127.0.0.1:8000/") &
fi

exec venv/bin/python manage.py runserver 127.0.0.1:8000
