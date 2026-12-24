#!/usr/bin/env bash
# Start MailHunterPro web UI w tle (po instalacji/bootstrapie).
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

VENV="$ROOT/.venv"
PY="$VENV/bin/python"
LOG_DIR="$ROOT/logs"
LOG_FILE="$LOG_DIR/web.log"
LOCK_FILE="$ROOT/data/mailhunter.lock"

mkdir -p "$LOG_DIR" "$ROOT/data"

if [ ! -x "$PY" ]; then
  echo "[mailhunter] brak środowiska .venv. Uruchamiam ./install_bootstrap.sh ..."
  ./install_bootstrap.sh
fi

if [ -f "$LOCK_FILE" ]; then
  PID="$(cat "$LOCK_FILE" 2>/dev/null || true)"
  if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then
    echo "[mailhunter] już działa (PID $PID). Użyj ./status.sh lub ./stop.sh."
    exit 0
  fi
fi

echo "🦅 MailHunterPro - Starting Web Dashboard..."
nohup "$PY" web/server.py "$@" >> "$LOG_FILE" 2>&1 &
PID=$!
sleep 1

if kill -0 "$PID" 2>/dev/null; then
  echo "[mailhunter] uruchomiony (PID $PID). Log: $LOG_FILE"
  echo "[mailhunter] sprawdź status: ./status.sh"
else
  echo "[mailhunter] nie udało się uruchomić. Ostatnie logi:"
  tail -n 40 "$LOG_FILE" || true
  exit 1
fi
