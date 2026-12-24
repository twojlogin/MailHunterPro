#!/usr/bin/env bash
# Stop MailHunterPro web UI (szuka po lockfile, potem po porcie).
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

LOCK_FILE="$ROOT/data/mailhunter.lock"
PID=""

if [ -f "$LOCK_FILE" ]; then
  PID="$(cat "$LOCK_FILE" 2>/dev/null || true)"
fi

if [ -n "$PID" ] && ! kill -0 "$PID" 2>/dev/null; then
  echo "[mailhunter] proces $PID z lockfile nie działa, usuwam stary lockfile."
  rm -f "$LOCK_FILE"
  PID=""
fi

if [ -z "$PID" ]; then
  PORT="$(python3 - <<'PY'
import json, urllib.request
for port in range(5001, 5051):
    try:
        with urllib.request.urlopen(f'http://127.0.0.1:{port}/api/ping', timeout=0.5) as r:
            data = json.loads(r.read().decode('utf-8', errors='ignore'))
            if data.get('app') == 'MailHunterPro':
                print(port)
                break
    except Exception:
        pass
PY
)"
  if [ -n "$PORT" ]; then
    PID="$(ss -ltnp "sport = :$PORT" 2>/dev/null | sed -n 's/.*pid=\([0-9]\+\).*/\1/p' | head -n1 || true)"
    if [ -n "$PID" ]; then
      echo "[mailhunter] znaleziono MailHunterPro na porcie $PORT (PID $PID)."
    fi
  fi
fi

if [ -z "$PID" ]; then
  echo "[mailhunter] nie znaleziono działającej instancji."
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
