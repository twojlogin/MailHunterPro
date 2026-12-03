#!/usr/bin/env bash
# Stop MailHunterPro web UI.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

LOCK_FILE="$ROOT/data/mailhunter.lock"

if [ ! -f "$LOCK_FILE" ]; then
  echo "[mailhunter] brak lockfile - wygląda na zatrzymany."
  exit 0
fi

PID="$(cat "$LOCK_FILE" 2>/dev/null || true)"
if [ -z "$PID" ]; then
  echo "[mailhunter] pusty lockfile, usuwam."
  rm -f "$LOCK_FILE"
  exit 0
fi

if ! kill -0 "$PID" 2>/dev/null; then
  echo "[mailhunter] proces $PID nie działa, usuwam stary lockfile."
  rm -f "$LOCK_FILE"
  exit 0
fi

echo "[mailhunter] zatrzymuję PID $PID..."
kill "$PID" 2>/dev/null || true

for _ in $(seq 1 20); do
  if ! kill -0 "$PID" 2>/dev/null; then
    echo "[mailhunter] zatrzymany."
    rm -f "$LOCK_FILE"
    exit 0
  fi
  sleep 0.2
done

echo "[mailhunter] wymuszam zatrzymanie PID $PID..."
kill -9 "$PID" 2>/dev/null || true
rm -f "$LOCK_FILE"
echo "[mailhunter] zatrzymany (SIGKILL)."
