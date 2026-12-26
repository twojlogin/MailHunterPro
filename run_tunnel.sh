#!/usr/bin/env bash
# Uruchom MailHunterPro lokalnie i wystaw przez Cloudflare Tunnel (cloudflared).
# UWAGA: tunel wystawia aplikację publicznie. Używaj świadomie.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

VENV="$ROOT/.venv"
PY="$VENV/bin/python"
HOST="127.0.0.1"  # celowo wymuszone: brak przypadkowego wystawienia na zewnątrz
PORT="${MAILHUNTER_PORT:-5001}"

if [ ! -x "$PY" ]; then
  echo "[mailhunter] brak środowiska .venv. Uruchamiam ./install_bootstrap.sh ..."
  ./install_bootstrap.sh
fi

if ! command -v cloudflared >/dev/null 2>&1; then
  echo "[mailhunter] brak cloudflared w PATH."
  echo "Zainstaluj cloudflared: https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/"
  exit 1
fi

PORT="$(python3 - "$PORT" <<'PY2'
import socket, sys
start = int(sys.argv[1])
for port in range(start, start + 50):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(('127.0.0.1', port))
        except OSError:
            continue
    print(port)
    break
else:
    print(start)
PY2
)"

echo "[mailhunter] UWAGA: Cloudflare Tunnel może wystawić aplikację publicznie."
echo "[mailhunter] Lokalnie: http://${HOST}:${PORT}"
"$PY" web/server.py --host "$HOST" --port "$PORT" "$@" &
APP_PID=$!

cleanup() {
  if kill -0 "$APP_PID" 2>/dev/null; then
    kill "$APP_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT INT TERM

sleep 2
cloudflared tunnel --url "http://${HOST}:${PORT}"
