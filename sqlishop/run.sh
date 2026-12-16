#!/usr/bin/env bash
# Start the Mortlake & Sons vulnerable training shop.
#   ./run.sh            -> http://127.0.0.1:5000
#   PORT=8080 ./run.sh  -> custom port
#   ./run.sh --reset    -> wipe shop.db, re-seed with NEW random table/column names
set -euo pipefail
cd "$(dirname "$0")"
if [ ! -x .venv/bin/python ]; then
    echo "[run] creating venv + installing flask..."
    python3 -m venv .venv
    .venv/bin/pip install --quiet flask
fi
exec .venv/bin/python app.py "$@"