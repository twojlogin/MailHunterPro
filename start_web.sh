#!/usr/bin/env bash
# Zgodnościowy wrapper: użyj ./run.sh (foreground) lub ./start.sh (tło).
set -Eeuo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec "$ROOT/run.sh" "$@"
