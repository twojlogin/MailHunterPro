#!/usr/bin/env bash
# Standardowy start MailHunterPro web UI.
# Tworzy .venv jeśli brak, instaluje zależności gdy potrzeba, uruchamia serwer.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

VENV="$ROOT/.venv"
PY="$VENV/bin/python"
PIP="$VENV/bin/pip"

if [ ! -x "$PY" ]; then
  echo "[mailhunter] tworzę .venv..."
  python3 -m venv "$VENV"
fi

REQ_HASH_FILE="$VENV/.requirements.sha256"
REQ_HASH="$(sha256sum requirements.txt | awk '{print $1}')"
OLD_HASH="$(cat "$REQ_HASH_FILE" 2>/dev/null || true)"
if [ "$REQ_HASH" != "$OLD_HASH" ] || ! "$PY" -c "import flask, bs4, requests" >/dev/null 2>&1; then
  echo "[mailhunter] instaluję zależności..."
  "$PIP" install --disable-pip-version-check -q --upgrade pip
  "$PIP" install --disable-pip-version-check -q -r requirements.txt
  echo "$REQ_HASH" > "$REQ_HASH_FILE"
fi

echo "🦅 MailHunterPro - Starting Web Dashboard..."
exec "$PY" web/server.py "$@"