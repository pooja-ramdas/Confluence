# Confluence Architecture Reference

## 1. System Components

### 1.1 Native C11 Core (`CallTrace-C`)
The core library provides zero-overhead, thread-safe function and memory lifecycle tracing:
- **Thread-Local Call Stacks**: Maintained via `_Thread_local` storage. Tracks logical function entries, exits, timestamps, monotonic clocks, and configurable timeout limits.
- **Ring Buffer Event Queue**: Bounded circular buffer (`ct_event_buffer_t`) synchronised with POSIX mutexes (`pthread_mutex_t`). Directly streams JSONL trace lines to local persistent storage.
- **Memory Allocation Interceptors**: Wraps `malloc`, `calloc`, `realloc`, and `free`. Uses an active hash table (`CT_MEM_HASH_BUCKETS`) and a bounded tombstone ring buffer (`CT_TOMBSTONE_CAPACITY`) to:
  - Detect unmatched memory leaks at shutdown (`MEMORY_LEAK`).
  - Intercept double-free attempts without invoking undefined behavior or crashing (`DOUBLE_FREE_ATTEMPT`).
  - Intercept frees on untracked or corrupted pointers (`INVALID_FREE_ATTEMPT`).
  - Preserve the original allocation when `realloc` fails (`MEMORY_REALLOC_FAIL`).
- **Array Bounds Interceptors**: Evaluates `CT_CHECK_BOUNDS` statically and dynamically to intercept out-of-bounds indexing.
- **Compiler Instrumentation Hooks**: Exposes `__cyg_profile_func_enter` and `__cyg_profile_func_exit` for compiler-assisted tracing (`-finstrument-functions`) with recursion guards.
- **External Diagnostics (`ct_diag`)**: Utility for Linux environments that inspects `/proc/<pid>/stack` and attaches via `ptrace(PTRACE_ATTACH)` to capture registers and instruction pointers, detaching cleanly.

### 1.2 Data Schemas & Provenance
All events are versioned (`schema_version: "1.0.0"`) and include:
- `event_id`: Unique UUIDv4 identifier.
- `session_id`: Unique trace session identifier.
- `sequence_number`: Monotonic counter within the session.
- `timestamp_utc`: ISO 8601 UTC timestamp with microsecond precision.
- `timestamp_us`: Epoch microseconds.
- `monotonic_ns`: High-resolution monotonic timer.
- `pid` & `tid`: Operating system process and thread IDs.
- `environment`: Explicit origin indicator (`linux_wsl2` vs `windows_host`).
- `host_id`: Identifier of host machine.

### 1.3 Persistence Layer (`shared/database/db.py`)
- SQLite 3 with Write-Ahead Logging (`PRAGMA journal_mode=WAL;`).
- Normal synchronous mode (`PRAGMA synchronous=NORMAL;`) and foreign keys enforced.
- Version-controlled schema migrations table (`_migrations`).
- Automatic retention policy manager (`purge_expired_data`) based on TTL days and maximum record capacity.

### 1.4 AI Root Cause Analysis Engine (`shared/ai/`)
- **Deterministic Pre-Analysis**: Programmatically flags memory leaks, double-frees, bounds violations, and timeout warnings before invoking any LLM.
- **Security & Secret Redaction**: Regex-based redaction of API keys, bearer tokens, passwords, and email addresses.
- **Prompt Injection Defense**: Sanitizes user logs against instruction override attacks.
- **GenAI adapter**: Gemini (`gemini-3.8-flash` by default) interprets bounded, redacted CallTrace evidence, NetWatch anomaly/metric summaries, and SecureOps scanner evidence. When Gemini is unavailable, the shared adapter can use Groq-hosted Qwen (`qwen/qwen3.8-27b` by default); deterministic analysis is the final fallback. OpenAI-compatible support remains available through the same adapter.
- **Structured output**: JSON output is size-limited and validated; trace/anomaly evidence IDs are restricted to deterministic findings. Requests have bounded timeouts/retries and failures return explicitly labeled deterministic output.
- **Hallucination Rejection**: Rejects any AI-suggested supporting event ID that does not exist in the genuine ingested telemetry dataset.
- **Offline Rule-Based Fallback**: Operates deterministically without requiring external API tokens, clearly designated as `rule_based_offline`.

Providers are invoked only by authenticated analysis/agent operations, not ordinary dashboard reads. The adapter validates structured output, redacts secrets, bounds request/response sizes, and cools down providers after quota, authorization, timeout, server, or malformed-output failures. It honors `Retry-After` and rate-limit reset headers where supplied. Stored investigations are reused by public reports. Keep `GEMINI_API_KEY` and `GROQ_API_KEY` exclusively in the backend secret manager; send only sanitized evidence approved for the provider's data-handling terms.

### 1.5 FastAPI Backend (`shared/api/`)
Exposes REST endpoints for telemetry ingestion, session queries, call tree reconstruction, memory profiling, and consolidated diagnostic reports.
