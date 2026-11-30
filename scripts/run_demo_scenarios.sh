#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(dirname "$SCRIPT_DIR")"
BUILD_DIR="$ROOT_DIR/build"
DEMO_BIN="$BUILD_DIR/demo/sample_c_app/demo_app"
OUT_DIR="$ROOT_DIR/demo/sample_reports"

mkdir -p "$OUT_DIR"

if [ ! -f "$DEMO_BIN" ]; then
    echo "Building demo_app..."
    cmake -B "$BUILD_DIR" -S "$ROOT_DIR"
    cmake --build "$BUILD_DIR" --target demo_app
fi

SCENARIOS=("normal" "nested" "timeout" "leak" "alloc_fail" "double_free" "bounds" "threads" "combined")

echo "=============================================="
echo "Running CallTrace-C Controlled Fault Scenarios"
echo "=============================================="

for SCENARIO in "${SCENARIOS[@]}"; do
    TRACE_FILE="$OUT_DIR/trace_${SCENARIO}.jsonl"
    rm -f "$TRACE_FILE"
    echo -n "Running scenario: $SCENARIO ... "
    "$DEMO_BIN" --scenario "$SCENARIO" --output "$TRACE_FILE" > /dev/null
    LINES=$(wc -l < "$TRACE_FILE")
    echo "DONE ($LINES events generated -> $TRACE_FILE)"
done

echo "=============================================="
echo "All scenarios executed successfully."
echo "Diagnostic traces saved to $OUT_DIR"
