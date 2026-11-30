#!/bin/bash
# demo/netwatch_demo.sh — Automated NetWatch end-to-end demonstration runner
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

echo "=== Running NetWatch End-to-End Live Demonstration ==="
cd "$REPO_ROOT"

# Ensure environment
export PYTHONPATH="$REPO_ROOT:$REPO_ROOT/project2-netwatch"

python3 demo/netwatch_demo.py
