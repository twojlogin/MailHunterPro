#!/usr/bin/env bash
# Bootstrap/aktualizacja środowiska MailHunterPro.
# Użycie:
#   ./install_bootstrap.sh            # utwórz/napraw .venv i zainstaluj zależności
#   ./install_bootstrap.sh --update   # wymuś aktualizację zależności
#   ./install_bootstrap.sh --clean    # usuń cache i przebuduj .venv
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

VENV="$ROOT/.venv"
PY="$VENV/bin/python"
PIP="$VENV/bin/pip"
REQ_HASH_FILE="$VENV/.requirements.sha256"

CLEAN=0
UPDATE=0
for arg in "$@"; do
  case "$arg" in
    --clean) CLEAN=1 ;;
    --update) UPDATE=1 ;;
    -h|--help)
      sed -n '2,8p' "$0"
      exit 0
      ;;
    *)
      echo "[mailhunter] nieznana opcja: $arg" >&2
      exit 2
      ;;
  esac
done

echo "[mailhunter] bootstrap: $ROOT"

if [ "$CLEAN" -eq 1 ]; then
  echo "[mailhunter] czyszczenie cache/środowiska..."
  rm -rf "$VENV" \
    "$ROOT"/.pytest_cache "$ROOT"/.ruff_cache \
    "$ROOT"/core/__pycache__ "$ROOT"/tests/__pycache__ "$ROOT"/web/__pycache__ \
    "$ROOT"/cli/__pycache__ "$ROOT"/gui/__pycache__ "$ROOT"/integrations/__pycache__ \
    "$ROOT"/security/__pycache__ "$ROOT"/utils/__pycache__
  find "$ROOT" -type d -name '__pycache__' -prune -exec rm -rf {} + 2>/dev/null || true
  find "$ROOT" -type f -name '*.pyc' -delete 2>/dev/null || true
fi

if [ ! -x "$PY" ]; then
  echo "[mailhunter] tworzę .venv..."
  python3 -m venv "$VENV"
fi

REQ_HASH="$(sha256sum requirements.txt | awk '{print $1}')"
OLD_HASH="$(cat "$REQ_HASH_FILE" 2>/dev/null || true)"
NEED_INSTALL=0
if [ "$UPDATE" -eq 1 ] || [ "$CLEAN" -eq 1 ] || [ "$REQ_HASH" != "$OLD_HASH" ]; then
  NEED_INSTALL=1
fi
if ! "$PY" -c "import flask, bs4, requests, cryptography" >/dev/null 2>&1; then
  NEED_INSTALL=1
fi

if [ "$NEED_INSTALL" -eq 1 ]; then
  echo "[mailhunter] instaluję/aktualizuję zależności..."
  "$PIP" install --disable-pip-version-check --upgrade pip
  "$PIP" install --disable-pip-version-check --upgrade -r requirements.txt
  echo "$REQ_HASH" > "$REQ_HASH_FILE"
else
  echo "[mailhunter] środowisko gotowe (zależności aktualne)."
fi

mkdir -p "$ROOT/data" "$ROOT/logs" "$ROOT/data/reports" "$ROOT/data/quarantine" "$ROOT/data/export"
echo "[mailhunter] gotowe. Uruchom: ./start.sh (tło) albo ./run.sh (foreground)"
