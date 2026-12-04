#!/usr/bin/env bash
set -e
cd "$(dirname "$0")/backend"
[ -d .venv ] && source .venv/bin/activate
[ -f .env ] || cp .env.example .env
exec uvicorn app.main:app --host 0.0.0.0 --port 8000
