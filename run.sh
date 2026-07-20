#!/usr/bin/env bash
# scapy-web launcher — creates a venv on first run, then starts the server.
#
#   ./run.sh            # http://127.0.0.1:8778  (dry-run works; live send needs sudo)
#   sudo ./run.sh       # enables real L2/raw packet transmission
#
# Env overrides: SCAPY_WEB_HOST, SCAPY_WEB_PORT
set -euo pipefail
cd "$(dirname "$0")"

VENV=".venv"
PY="${PYTHON:-python3}"

if [ ! -d "$VENV" ]; then
  echo "· creating virtualenv ($VENV)…"
  "$PY" -m venv "$VENV"
  "$VENV/bin/pip" install --quiet --upgrade pip
  echo "· installing requirements (scapy, fastapi, uvicorn)…"
  "$VENV/bin/pip" install --quiet -r requirements.txt
fi

# When launched via sudo, keep using the venv interpreter.
exec "$VENV/bin/python" backend/app.py
