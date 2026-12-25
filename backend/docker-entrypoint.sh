#!/bin/sh
set -e

mkdir -p /app/data/scan_root
echo "[VulnPulse] Running Alembic database migrations..."
alembic upgrade head

echo "[VulnPulse] Starting FastAPI server..."
exec uvicorn app.main:app --host 0.0.0.0 --port 8000
