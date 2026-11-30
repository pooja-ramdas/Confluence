# Confluence Project Status

## Overview
- Project Name: Confluence
- Repository: https://github.com/pooja-ramdas/Confluence.git
- Current Phase: Task 1/5 — Confluence Foundation + CallTrace-C
- Target Architecture: Linux x86-64 (WSL2 compatible) + Python FastAPI + SQLite

## Architecture Decisions
1. **Native C11 Core (`libcalltrace`)**: Implemented in clean C11 with POSIX thread-safety (`pthread`), monotonic microsecond timers (`clock_gettime`), thread-local call stacks (`_Thread_local`), bounded ring buffer trace queue, and safe memory interceptors (`ct_malloc`, `ct_calloc`, `ct_realloc`, `ct_free`) detecting leaks, double-frees, and bounds violations without invoking undefined behavior.
2. **Environment & Host Separation**: Strict distinction between Linux/WSL execution telemetry (`environment: "linux_wsl2"`) and Windows host telemetry (`environment: "windows_host"`).
3. **Trace Format**: JSONL streaming format with schema versioning (`schema_version: "1.0.0"`), unique session ID, monotonic event sequence numbers, UTC timestamps, PID, TID, and provenance.
4. **Shared Persistence**: SQLite with Write-Ahead Logging (`WAL`), foreign key enforcement, migrations table, index optimizations, bounded retention (TTL + count limit), and persistent volume storage.
5. **Deterministic Pre-Analysis & AI RCA**: Deterministic detection rules for memory leaks, double-frees, bounds violations, and timeout events run prior to optional LLM synthesis. Prompt sanitization defends against log-injection attacks, and AI references are strictly validated against genuine ingested event IDs. Offline rule-based fallback when LLM credentials are not provided.
6. **Decoupled Trace Ingestion**: Core C library writes high-performance JSONL files locally; an ingestion CLI/agent transfers traces to the FastAPI backend over HTTP, avoiding heavy HTTP/networking dependencies in the C library.

## Completed Features
- [x] Monorepo structure, root CMakeLists.txt, Docker configuration, and CI workflows.
- [ ] CallTrace-C native library (`libcalltrace.so`, `libcalltrace.a`, `calltrace.h`).
- [ ] Third-party consumer example (linked + dynamic dlopen).
- [ ] Controlled fault demonstration scenario suite.
- [ ] Shared SQLite schema, migrations, and repository layer.
- [ ] Python trace parser, call-tree reconstructor, and deterministic/LLM RCA engine.
- [ ] FastAPI backend service with ingestion, query, call-tree, memory-stats, and RCA endpoints.
- [ ] Comprehensive CTest and Pytest suites with measured performance baseline.

## Test Results
*(Pending test run)*

## Blockers & Mitigations
- None. Windows environment uses a dedicated WSL2 distribution (`ConfluenceLinux` on D: drive) with GCC 14.2.0, CMake 3.31.1, and Linux headers for native Linux x86-64 compilation and testing.

## Next Steps
1. Implement CallTrace-C library and headers.
2. Implement third-party consumer and fault scenarios.
3. Implement shared Pydantic schemas and SQLite database.
4. Implement AI root cause investigation engine and FastAPI endpoints.
5. Run CTest and Pytest suites, record benchmarks, commit and push checkpoints.
