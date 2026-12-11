#!/usr/bin/env bash
# ThreatWatch without Docker (Mac / Linux). Needs Python 3.10+.
set -e
cd "$(dirname "$0")"
PY=$(command -v python3 || command -v python || true)
if [ -z "$PY" ] || ! "$PY" -c "import sys; sys.exit(sys.version_info < (3,10))"; then
  echo "ThreatWatch needs Python 3.10 or newer: https://www.python.org/downloads/"; exit 1
fi
[ -x backend/.venv/bin/python ] || { echo "Setting up (first run only)..."; "$PY" -m venv backend/.venv; }
backend/.venv/bin/python -m pip install --disable-pip-version-check -q -r backend/requirements.txt
backend/.venv/bin/python setup_env.py
PORT=$(grep -E '^PORT=' .env | cut -d= -f2); PORT=${PORT:-8080}
echo; echo "ThreatWatch is running on http://localhost:$PORT  (Ctrl+C to stop)"; echo
cd backend && exec .venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port "$PORT"
