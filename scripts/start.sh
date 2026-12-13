#!/usr/bin/env bash
set -e

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$DIR"

# Detect LAN IP
# Note: You can override automatic adapter detection by setting the LAN_IP environment variable
# e.g.: export LAN_IP="192.168.1.100"; ./scripts/start.sh
if [ -n "$LAN_IP" ]; then
    DETECTED_IP="$LAN_IP"
    ADAPTER_INFO="Environment Override ($LAN_IP)"
else
    DETECTED_IP=$(ip route get 1.1.1.1 2>/dev/null | awk '{print $7; exit}' || hostname -I 2>/dev/null | awk '{print $1}' || echo "127.0.0.1")
    ADAPTER_NAME=$(ip route get 1.1.1.1 2>/dev/null | awk '{print $5; exit}' || echo "default")
    ADAPTER_INFO="$ADAPTER_NAME (IPv4: $DETECTED_IP)"
fi

export LAN_IP="$DETECTED_IP"
export REDLAB_ALLOWED_ORIGINS="http://127.0.0.1:9000,http://localhost:9000,http://${DETECTED_IP}:9000"

echo "=========================================================="
echo "                SENTINEL-X LAB INITIALIZATION             "
echo "=========================================================="
echo "Chosen Network Adapter: $ADAPTER_INFO"
echo "Detected LAN IP: $DETECTED_IP"
echo "Allowed REDLAB Origins: $REDLAB_ALLOWED_ORIGINS"
echo ""
echo "URLs:"
echo "  Defense Center (Local):  http://127.0.0.1:8000"
echo "  Defense Center (Dev):    http://localhost:5173"
echo "  REDLAB Simulator:        http://127.0.0.1:9000"
echo "  REDLAB Mobile/LAN:       http://${DETECTED_IP}:9000"
echo "  FastAPI Health/Docs:     http://127.0.0.1:8000/api/health"
echo "=========================================================="

if [ ! -d "defense-center/dist" ]; then
    echo "Building Defense Center frontend..."
    (cd defense-center && npm run build)
fi

if [ ! -d "redlab/dist" ]; then
    echo "Building REDLAB frontend..."
    (cd redlab && npm run build)
fi

PYTHON="backend/venv/bin/python"
if [ ! -f "$PYTHON" ]; then
    PYTHON="python3"
fi

# Start REDLAB server in background
$PYTHON backend/redlab_server.py &
REDLAB_PID=$!

trap "kill $REDLAB_PID 2>/dev/null || true" EXIT INT TERM

# Start FastAPI API on 8000
$PYTHON -m uvicorn app.main:app --app-dir backend --host 0.0.0.0 --port 8000 --no-proxy-headers
