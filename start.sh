#!/bin/sh
set -eu
cd "$(dirname "$0")"
umask 077
if [ -f ./local.env ]; then
  set -a
  . ./local.env
  set +a
fi
PY=python3
if [ -x .venv/bin/python ]; then PY=.venv/bin/python; fi
export MODE="${1:-${MODE:-live}}"
exec "$PY" -B server.py start
