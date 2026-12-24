#!/usr/bin/env bash
# Status MailHunterPro web UI (szuka po lockfile i porcie).
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

LOCK_FILE="$ROOT/data/mailhunter.lock"
PID=""
RUNNING="no"

if [ -f "$LOCK_FILE" ]; then
  PID="$(cat "$LOCK_FILE" 2>/dev/null || true)"
  if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then
    RUNNING="yes"
  fi
fi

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

if [ "$RUNNING" = "yes" ]; then
  echo "[mailhunter] status: RUNNING"
  echo "[mailhunter] pid: $PID"
else
  echo "[mailhunter] status: STOPPED"
  [ -n "$PID" ] && echo "[mailhunter] stale lock pid: $PID"
fi

if [ -n "$PORT" ]; then
  echo "[mailhunter] port: $PORT"
  echo "[mailhunter] url: http://127.0.0.1:$PORT"
else
  echo "[mailhunter] port: not detected"
fi

if [ "$RUNNING" = "no" ] && [ -n "$PORT" ]; then
  echo "[mailhunter] uwaga: wykryto działający endpoint, ale lockfile/PID się nie zgadza."
fi
