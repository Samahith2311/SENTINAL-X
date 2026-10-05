#!/usr/bin/env bash
# scripts/start_lab.sh — Linux/macOS launcher for Sentinel-X Live Lab

SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
PROJECT_ROOT="$( dirname "$SCRIPT_DIR" )"
cd "$PROJECT_ROOT"

echo "Launching Sentinel-X Live Lab..."
python3 "$SCRIPT_DIR/start_lab.py"
