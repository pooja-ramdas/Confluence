#!/usr/bin/env bash
# secureops_demo.sh — Wrapper to run the SecureOps Agent demonstration.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

export PYTHONPATH="${REPO_ROOT}:${REPO_ROOT}/project3-devsecops:${PYTHONPATH:-}"

echo "Starting SecureOps Autonomous Agent Demonstration..."
python3 "${SCRIPT_DIR}/secureops_demo.py"
