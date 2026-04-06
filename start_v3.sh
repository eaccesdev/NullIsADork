#!/bin/bash
# MadyDorker v7.2 — Start Script with Auto-Restart
# Usage: ./start_v3.sh

cd "$(dirname "$0")"

# Load .env if present
if [ -f .env ]; then
    set -a; source .env; set +a
    echo "[+] Loaded .env"
fi

# Raise file descriptor limits for high-concurrency scanning
ulimit -n 65535 2>/dev/null || ulimit -n 32768 2>/dev/null || true

# Activate venv if present
if [ -d venv ]; then
    source venv/bin/activate
    echo "[+] Activated venv"
fi

echo "=== MadyDorker v7.2 — BEAST MODE ==="

# Auto-restart loop — bot restarts automatically on crash
MAX_RESTARTS=50
RESTART_COUNT=0
while [ "$RESTART_COUNT" -lt "$MAX_RESTARTS" ]; do
    echo "[+] Starting bot (attempt $((RESTART_COUNT + 1))/$MAX_RESTARTS)..."
    python3 main_v3.py
    EXIT_CODE=$?
    RESTART_COUNT=$((RESTART_COUNT + 1))
    if [ "$EXIT_CODE" -eq 0 ]; then
        echo "[*] Bot exited cleanly (code 0). Stopping."
        break
    fi
    echo "[!] Bot crashed with exit code $EXIT_CODE. Restarting in 10s... ($RESTART_COUNT/$MAX_RESTARTS)"
    sleep 10
done

if [ "$RESTART_COUNT" -ge "$MAX_RESTARTS" ]; then
    echo "[!!!] Max restarts ($MAX_RESTARTS) reached. Giving up."
fi
