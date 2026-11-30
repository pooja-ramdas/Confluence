# Confluence: AI-Augmented Observability & Reliability Engineering Platform

[![Confluence CI](https://github.com/pooja-ramdas/Confluence/actions/workflows/ci.yml/badge.svg)](https://github.com/pooja-ramdas/Confluence/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Confluence is an enterprise-grade AI-augmented observability and reliability engineering platform unifying native process execution tracing, controlled fault injection, automated root cause investigation (RCA), and continuous telemetry persistence.

---

## Architecture Overview

```
                      +---------------------------------------+
                      |           Target Workload             |
                      |  (C11 / Linux x86-64 / WSL2 Services) |
                      +-------------------+-------------------+
                                          |
                                          | CT_ENTER / CT_EXIT / CT_MALLOC
                                          v
                      +---------------------------------------+
                      |              CallTrace-C              |
                      |   libcalltrace.so / libcalltrace.a    |
                      |   Thread-Local Stacks, Ring Buffer,   |
                      |   Tombstone Memory & Bounds Intercept |
                      +-------------------+-------------------+
                                          |
                                          | JSONL Trace Streaming
                                          v
                      +---------------------------------------+
                      |         Trace Uploader Agent          |
                      |   (scripts/upload_trace.py / REST)    |
                      +-------------------+-------------------+
                                          |
                                          | POST /api/v1/traces/ingest
                                          v
+----------------------------------------------------------------------------------+
|                              Confluence Backend Service                          |
|                                                                                  |
|  +--------------------+   +-----------------------+   +-----------------------+  |
|  |   FastAPI REST     |   |   SQLite Storage      |   |   Root Cause Engine   |  |
|  |   - Ingestion API  |-->|   - WAL Mode Enabled  |<--|   - Deterministic Rules|  |
|  |   - Sessions & Tree|   |   - Schema Migrations |   |   - Secret Redaction  |  |
|  |   - RCA & Reports  |   |   - Bounded Retention |   |   - OpenAI / Gemini   |  |
|  +--------------------+   +-----------------------+   +-----------------------+  |
+----------------------------------------------------------------------------------+
```

---

## Monorepo Layout

```
.
|-- project1-calltrace/          # Reusable C11 CallTrace library, tests, examples
|   |-- include/calltrace/       # Public API header (calltrace.h)
|   |-- src/                     # Core runtime: ring buffer, memory tracker, unwinder
|   |-- tests/                   # CTest test suite (nested, multithreaded, bounds, timeout)
|   |-- examples/                # Independent consumers (linked & dynamic dlopen)
|   `-- CMakeLists.txt           # Modern CMake configuration with export & install rules
|-- project2-netwatch/           # Network anomaly detection module (Task 2)
|-- project3-devsecops/          # Automated scanner and agent policies (Task 3)
|-- shared/                      # Shared Python backend and schemas
|   |-- api/                     # FastAPI app, authentication, configuration
|   |-- ai/                      # Trace parser, deterministic RCA, LLM adapter
|   |-- database/                # SQLite manager (WAL mode, migrations, retention)
|   |-- schemas/                 # Versioned Pydantic schemas (traces, RCA, metrics)
|   `-- tests/                   # Pytest test suite for database, API, and RCA
|-- demo/                        # Controlled fault demo app & diagnostic traces
|   |-- sample_c_app/            # Demonstrates 9 fault scenarios with CallTrace-C
|   `-- sample_reports/          # Generated JSONL diagnostic traces
|-- docs/                        # Architecture, API references, and project status
|-- scripts/                     # Automated runners and ingestion uploaders
|-- docker-compose.yml           # Backend container orchestration
`-- CMakeLists.txt               # Root CMake orchestration
```

---

## Quickstart & Build Instructions

### 1. Prerequisites
- **Linux x86-64 / WSL2**: GCC 11+, CMake 3.20+, Make/Ninja, libunwind
- **Python**: 3.8+ with `pip install -r shared/requirements.txt`

### 2. Build CallTrace-C and Run Native Tests
```bash
# Configure CMake
cmake -B build -S . -DCMAKE_BUILD_TYPE=RelWithDebInfo

# Build all targets (libraries, tests, consumers, demo app)
cmake --build build --parallel

# Run CTest suite
ctest --test-dir build --output-on-failure
```

### 3. Run Controlled Fault Scenarios
```bash
# Execute all 9 controlled fault scenarios
./scripts/run_demo_scenarios.sh
# Diagnostic traces are generated in demo/sample_reports/*.jsonl
```

### 4. Run Python Backend & RCA Engine Tests
```bash
# Execute Pytest test suite
python -m pytest -v shared/tests
```

### 5. Start Backend Server & Ingest Traces
```bash
# Start FastAPI service
python -m uvicorn shared.api.app:app --host 0.0.0.0 --port 8000

# In another terminal, upload a generated trace file
python scripts/upload_trace.py demo/sample_reports/trace_leak.jsonl --token confluence_dev_secret_token_12345
```

---

## Controlled Fault Scenarios Demonstrated

| Scenario | Command Flag | Intercepted Mechanism |
| :--- | :--- | :--- |
| **Normal Execution** | `-s normal` | Clean allocation, nesting, and execution. |
| **Nested Calls** | `-s nested` | 3-level deep call stack tracking (`level_a` -> `level_b` -> `level_c`). |
| **Timeout Warning** | `-s timeout` | Intercepts function exceeding 30ms threshold with 60ms simulated execution. |
| **Tracked Memory Leak** | `-s leak` | Omits `free()`; detected and emitted as `MEMORY_LEAK` event at shutdown. |
| **Allocation Failure** | `-s alloc_fail` | Attempts huge allocation; caught safely and logged without crash. |
| **Double-Free Guard** | `-s double_free` | Intercepted via tombstone ring buffer; second `free()` neutralized safely. |
| **Array Bounds Check** | `-s bounds` | Prevents index out of bounds; logs `BOUNDS_VIOLATION` event. |
| **Multithreading** | `-s threads` | Concurrent threads performing simultaneous allocations and tracing. |
| **Combined Fault** | `-s combined` | Composite multi-fault sequence with full diagnostic recovery. |

---

## Verification & Benchmarks

- **CTest Suite**: 8/8 tests passed (100% pass rate).
- **Pytest Suite**: 13/13 tests passed (100% pass rate).
- **Instrumentation Overhead**: Measured net overhead of `< 0.05 microseconds` per call against uninstrumented baseline.
