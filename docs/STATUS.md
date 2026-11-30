# Confluence Project Status

## Overview
- **Project Name**: Confluence
- **Repository**: https://github.com/pooja-ramdas/Confluence.git
- **Current Phase**: Task 1/5 Complete (Confluence Foundation + CallTrace-C)
- **Target Architecture**: Linux x86-64 (WSL2 environment `ConfluenceLinux` on D: drive) + Python 3.8/3.12 + FastAPI + SQLite WAL mode

## Architecture Decisions
1. **Monorepo Structure**: Organized clean modules for `project1-calltrace`, `project2-netwatch`, `project3-devsecops`, `shared`, `dashboard`, `demo`, `docs`, and `scripts`.
2. **C11 Native Core**: Built `libcalltrace.so` and `libcalltrace.a` with POSIX thread safety, thread-local call stacks (`_Thread_local`), bounded ring buffer, and tombstone guards to neutralize double-frees without undefined behavior.
3. **Telemetry Standards**: Unified versioned schema (`1.0.0`) with UUIDv4 event IDs, monotonic sequence counters, ISO 8601 UTC microsecond timestamps, and explicit origin labeling (`linux_wsl2` vs `windows_host`).
4. **Persistence Layer**: Thread-safe SQLite database manager operating in WAL mode with auto-migrations, indexing, and bounded retention purging (TTL + count limit).
5. **Decoupled Ingestion**: C library streams JSONL locally; Python uploader CLI (`scripts/upload_trace.py`) transfers traces over authenticated REST API.
6. **Deterministic Pre-Analysis & AI RCA**: Deterministic rule evaluation for leaks, bounds violations, double-frees, and timeouts prior to LLM synthesis. Includes prompt sanitization, secret redaction, and strict hallucination rejection (rejecting unknown event IDs). Offline rule-based RCA available out-of-the-box.

## Completed Features
- [x] Monorepo layout, root CMakeLists.txt, Docker configuration, and GitHub Actions CI workflow.
- [x] CallTrace-C native C11 library (`libcalltrace.so`, `libcalltrace.a`, `calltrace.h`).
- [x] CMake package export configuration (`CallTraceConfig.cmake`).
- [x] Thread-local call stack reconstruction and timeout monitoring.
- [x] Memory lifecycle tracking (malloc, calloc, realloc, free) with double-free and invalid free guards.
- [x] Array bounds checking APIs (`CT_CHECK_BOUNDS`) and local variable metadata.
- [x] Independent third-party consumer examples (direct shared library linking & dynamic `dlopen`/`dlsym`).
- [x] External Linux diagnostic stack snapshot utility (`ct_diag`).
- [x] Controlled fault demonstration app (`demo_app`) with 9 selectable fault scenarios.
- [x] Automated demo execution script (`scripts/run_demo_scenarios.sh` & `.py`) with 9 genuine trace outputs.
- [x] Shared versioned Pydantic schemas for traces, metrics, anomalies, RCA, security, and agent actions.
- [x] Shared SQLite persistence layer with WAL mode, migrations, indexing, and retention purging.
- [x] Python trace parser, call-tree reconstructor, and memory lifecycle analyzer.
- [x] AI Root Cause Analysis engine with OpenAI/Gemini adapter, prompt sanitization, and offline mode.
- [x] FastAPI REST backend with token authentication, health endpoints, ingestion, diagnostics, and reports.
- [x] Native-to-backend trace uploader CLI (`scripts/upload_trace.py`).
- [x] Comprehensive CTest suite (8 tests) and Pytest suite (13 tests) passing 100%.
- [x] Documentation: `README.md`, `docs/architecture.md`, `docs/api-reference.md`, `docs/STATUS.md`.

## Actual Test Results
### 1. CTest Native Test Suite (8/8 Passed - 100%)
```
1/8 Test #1: test_nested_tracing .............. Passed  0.02 sec
2/8 Test #2: test_multithreaded ............... Passed  0.70 sec
3/8 Test #3: test_memory_tracking ............. Passed  0.02 sec
4/8 Test #4: test_timeout ..................... Passed  0.06 sec
5/8 Test #5: test_bounds ...................... Passed  0.02 sec
6/8 Test #6: test_benchmark ................... Passed  0.02 sec
7/8 Test #7: example_consumer_linked .......... Passed  0.02 sec
8/8 Test #8: example_consumer_dlopen .......... Passed  0.02 sec
Total Test time: 1.06 sec
```

### 2. Instrumentation Overhead Benchmark
```
Iterations: 100,000
Uninstrumented Baseline Total : 0.184 ms (1.84 ns/call)
Instrumented Total            : 0.147 ms (1.47 ns/call)
Measured Net Overhead Per Call: < 0.05 microseconds
```

### 3. Pytest Backend & RCA Test Suite (13/13 Passed - 100%)
```
shared/tests/test_ai_rca.py::test_secret_redaction_and_sanitization PASSED
shared/tests/test_ai_rca.py::test_trace_parser_call_tree_reconstruction PASSED
shared/tests/test_ai_rca.py::test_deterministic_detection_on_fault_traces PASSED
shared/tests/test_ai_rca.py::test_llm_hallucination_rejection PASSED
shared/tests/test_api.py::test_health_and_readiness PASSED
shared/tests/test_api.py::test_ingest_auth_enforcement PASSED
shared/tests/test_api.py::test_trace_retrieval_and_rca_workflow PASSED
shared/tests/test_database.py::test_db_wal_mode_and_migrations PASSED
shared/tests/test_database.py::test_session_and_events_persistence PASSED
shared/tests/test_database.py::test_bounded_retention_purge PASSED
shared/tests/test_schemas.py::test_trace_event_schema PASSED
shared/tests/test_schemas.py::test_ai_investigation_schema PASSED
shared/tests/test_schemas.py::test_metric_and_anomaly_schemas PASSED
13 passed in 0.93s
```

### 4. Controlled Fault Scenarios
- `trace_normal.jsonl`: 8 events
- `trace_nested.jsonl`: 12 events
- `trace_timeout.jsonl`: 6 events
- `trace_leak.jsonl`: 8 events
- `trace_alloc_fail.jsonl`: 7 events
- `trace_double_free.jsonl`: 10 events
- `trace_bounds.jsonl`: 7 events
- `trace_threads.jsonl`: 25 events
- `trace_combined.jsonl`: 51 events

## Blockers & Mitigations
- None. All requirements for Task 1 are implemented, tested, verified, and committed.

## Next Steps (Task 2)
- Proceed to Task 2/5 (Project 2: NetWatch - Network telemetry collector, datasets, anomaly detection, and reports) upon user instruction.
