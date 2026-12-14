# Confluence: AI-Augmented Observability & Reliability Engineering Platform

[![Confluence CI](https://github.com/pooja-ramdas/Confluence/actions/workflows/ci.yml/badge.svg)](https://github.com/pooja-ramdas/Confluence/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Confluence is an engineering console for runtime diagnostics, network observability, and approval-gated DevSecOps automation. The React dashboard reads actual FastAPI data and labels each source scope.

Architecture and operating details: [architecture](docs/architecture.md) · [API reference](docs/api-reference.md) · [deployment](docs/deployment.md) · [evaluation](docs/evaluation.md) · [security](docs/security.md) · [demo guide](docs/demo-guide.md) · [current status](docs/STATUS.md).

**Public production:** [Confluence dashboard](https://confluence-snowy-ten.vercel.app) · [FastAPI / OpenAPI](https://confluence-api-qyvc.onrender.com/api/docs) · [Backend readiness](https://confluence-api-qyvc.onrender.com/ready). The Render Free backend may sleep and take 50+ seconds to wake; readiness confirms the persistent Turso database is connected. The public read-only demo currently contains eight recorded CallTrace sessions and twelve NetWatch sessions; privileged ingestion and agent operations remain authenticated. The verified Linux x86-64 glibc native prerelease is [v1.0.0-rc.2](https://github.com/pooja-ramdas/Confluence/releases/tag/v1.0.0-rc.2). See [deployment status and prerequisites](docs/deployment.md).

---

## Local startup

### Windows startup (Docker or native fallback)

From the repository root, run `powershell -ExecutionPolicy Bypass -File scripts/start.ps1`. It uses Docker Compose when the Linux engine is available; otherwise it builds and starts FastAPI plus the React production preview on loopback (`http://localhost:8080`, API `http://localhost:8000`). The first run creates a private, ignored `.env` token only if none exists and reuses the existing root `confluence.db`. Use `scripts/status.ps1` to check health and `scripts/stop.ps1` to stop only Confluence services. The native fallback uses the existing Windows Python and Node dependencies; live Linux-native collection is unavailable in that mode.

### Run the integrated platform

Requirements: Docker Compose v2. Set separate ingestion and operator tokens (never commit them) and start both services:

```powershell
$env:API_AUTH_TOKEN = (& python -c "import secrets; print(secrets.token_urlsafe(32))").Trim()
$env:ADMIN_AUTH_TOKEN = (& python -c "import secrets; print(secrets.token_urlsafe(32))").Trim()
docker compose up --build -d
```

Open <http://localhost:8080>; the API and OpenAPI docs are at <http://localhost:8000/api/docs>. Keep the collector `API_AUTH_TOKEN` separate from the operator-only `ADMIN_AUTH_TOKEN`. The container initializes public recordings at startup through authenticated ingestion: CallTrace runs its native safe scenarios, NetWatch measures bounded Linux workloads with the native collector, and Cisco samples are parsed from the licensed source dataset through the existing replay pipeline. Cisco source files are not bundled; sanitized compact samples and the CDLA-Permissive-1.0 notice are in `demo/public_samples/`. The initializer is stable-ID/idempotent and requires both backend tokens. Optional Gemini GenAI runs only on authenticated analysis/agent actions; set backend-only `LLM_PROVIDER=gemini`, `GEMINI_MODEL=gemini-3.8-flash`, and `GEMINI_API_KEY`. Stored historical investigations are served to public demo readers without additional model calls. Missing credentials, quota exhaustion, invalid output, or request failures use clearly labeled deterministic analysis. See [Gemini integration and deployment](docs/deployment.md#gemini-genai). Read-only anonymous API access is limited to records explicitly marked as public demos; private telemetry and all ingestion/agent operations stay authenticated.

For frontend development: `cd dashboard/frontend; npm ci; npm run dev`. See [dashboard/frontend/README.md](dashboard/frontend/README.md).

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
|  |   - RCA & Reports  |   |   - Bounded Retention |   |   - Gemini GenAI      |  |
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
|-- project2-netwatch/           # Network & system telemetry collector, anomaly detection, replay
|   |-- collector/               # C11 Linux proc/net collector executable (netwatch)
|   |-- datasets/                # Cisco telemetry downloader, parser, and manifest
|   |-- anomaly_detection/       # Threshold, rolling MAD, and Isolation Forest detectors
|   |-- reports/                 # Unified HTML and PDF report generator
|   `-- tests/                   # Test suite for collector, parser, replay, and detectors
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
python scripts/upload_trace.py demo/sample_reports/trace_leak.jsonl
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

## Project 2 — NetWatch Metrics Collector & Anomaly AI

### 1. Build & Run Native C11 Collector
```bash
# Build netwatch
cmake --build build --target netwatch

# Collect system-level CPU, memory, load, and interface telemetry
./build/project2-netwatch/collector/netwatch --system --interface eth0 --interval 1 --duration 10

# Attach to existing running process by PID
./build/project2-netwatch/collector/netwatch --pid 1234 --interval 0.5 --duration 30

# Launch child command and stream telemetry to backend
./build/project2-netwatch/collector/netwatch --launch "./build/demo/sample_c_app/demo_app -s combined" \
  --backend http://localhost:8000/api/v2/metrics/ingest --token "$API_AUTH_TOKEN"
```

### 2. End-to-End Live Workload & Cisco Replay Demo
```bash
# Run automated demonstration script
./demo/netwatch_demo.sh
# Generates reports in demo/sample_reports/netwatch_report_*.html and *.pdf
```

---

## Verification & Benchmarks

- **CTest Native Suite**: 8/8 tests passed (100% pass rate).
- **Pytest Suite**: 32/32 tests passed (100% pass rate).
- **CallTrace-C Overhead**: `< 0.05 microseconds` per instrumented function call.
- **NetWatch Collector Overhead**: **768 KB** maximum RSS, **0% CPU** consumption measured under Linux.
- **Cisco Ground Truth Evaluation**: 11/11 BGP clear anomalies detected (100% Precision, 100% Recall, 1.0 F1 score).
