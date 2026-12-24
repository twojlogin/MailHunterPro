#!/usr/bin/env bash
# Uruchom MailHunterPro web UI na pierwszym planie.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

VENV="$ROOT/.venv"
PY="$VENV/bin/python"

if [ ! -x "$PY" ]; then
  echo "[mailhunter] brak środowiska .venv. Uruchamiam ./install_bootstrap.sh ..."
  ./install_bootstrap.sh
fi

echo "🦅 MailHunterPro - Starting Web Dashboard..."
exec "$PY" web/server.py "$@"
