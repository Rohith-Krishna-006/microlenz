#!/usr/bin/env bash
set -e
cd "$(dirname "$0")/backend"
[ -d .venv ] && source .venv/bin/activate
python scripts/send_test_incident.py "$@"
