"""
Thread-safe SQLite database manager with WAL mode, migrations, indexing, and retention purging.
"""

import sqlite3
import json
import uuid
import hashlib
import logging
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import List, Dict, Any, Optional
from datetime import datetime, timedelta, timezone

logger = logging.getLogger("confluence.database")


class _RemoteRow(dict):
    """Mapping-style row with SQLite's integer-index access for libSQL results."""

    def __init__(self, columns, values):
        self._ordered = tuple(values)
        super().__init__(zip(columns, self._ordered))

    def __getitem__(self, key):
        if isinstance(key, int):
            return self._ordered[key]
        return super().__getitem__(key)


class _RemoteCursor:
    def __init__(self, cursor):
        self._cursor = cursor

    @property
    def description(self):
        return self._cursor.description

    @property
    def rowcount(self):
        return self._cursor.rowcount

    def _row(self, values):
        if values is None:
            return None
        columns = [column[0] for column in (self.description or ())]
        return _RemoteRow(columns, values)

    def fetchone(self):
        return self._row(self._cursor.fetchone())

    def fetchall(self):
        return [self._row(row) for row in self._cursor.fetchall()]

    def fetchmany(self, size=None):
        rows = self._cursor.fetchmany() if size is None else self._cursor.fetchmany(size)
        return [self._row(row) for row in rows]

    def __getattr__(self, name):
        return getattr(self._cursor, name)


class _RemoteConnection:
    def __init__(self, connection, reconnect):
        self._connection = connection
        self._reconnect = reconnect

    @staticmethod
    def _closed_transport(exc):
        return "connection closed before message completed" in str(exc).lower()

    def _reset(self):
        try:
            self._connection.close()
        except Exception:
            pass
        self._connection = self._reconnect()

    def execute(self, sql, parameters=()):
        try:
            cursor = self._connection.execute(sql, parameters)
        except Exception as exc:
            if not self._closed_transport(exc):
                raise
            self._reset()
            if not sql.lstrip().upper().startswith(("SELECT", "PRAGMA", "EXPLAIN")):
                raise
            cursor = self._connection.execute(sql, parameters)
        return _RemoteCursor(cursor)

    def executemany(self, sql, parameters):
        try:
            return _RemoteCursor(self._connection.executemany(sql, parameters))
        except Exception as exc:
            if self._closed_transport(exc):
                self._reset()
            raise

    def cursor(self):
        return _RemoteCursor(self._connection.cursor())

    def commit(self):
        self._connection.commit()

    def rollback(self):
        self._connection.rollback()

    def close(self):
        self._connection.close()

MIGRATIONS = [
    # Migration 1: Trace sessions and events
    """
    CREATE TABLE IF NOT EXISTS _migrations (
        version INTEGER PRIMARY KEY,
        applied_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS trace_sessions (
        session_id TEXT PRIMARY KEY,
        host_id TEXT NOT NULL,
        environment TEXT NOT NULL,
        start_time_utc TEXT NOT NULL,
        end_time_utc TEXT,
        total_events INTEGER DEFAULT 0,
        leak_count INTEGER DEFAULT 0,
        status TEXT DEFAULT 'COMPLETED',
        created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS trace_events (
        event_id TEXT PRIMARY KEY,
        session_id TEXT NOT NULL,
        sequence_number INTEGER NOT NULL,
        timestamp_utc TEXT NOT NULL,
        timestamp_us INTEGER NOT NULL,
        monotonic_ns INTEGER NOT NULL,
        pid INTEGER NOT NULL,
        tid INTEGER NOT NULL,
        environment TEXT NOT NULL,
        host_id TEXT NOT NULL,
        event_type TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (session_id) REFERENCES trace_sessions(session_id) ON DELETE CASCADE
    );

    CREATE INDEX IF NOT EXISTS idx_events_session ON trace_events(session_id, sequence_number);
    CREATE INDEX IF NOT EXISTS idx_events_type ON trace_events(event_type);
    CREATE INDEX IF NOT EXISTS idx_events_ts ON trace_events(timestamp_us);
    """,

    # Migration 2: AI Root Cause Investigations
    """
    CREATE TABLE IF NOT EXISTS ai_investigations (
        investigation_id TEXT PRIMARY KEY,
        session_id TEXT NOT NULL,
        timestamp_utc TEXT NOT NULL,
        analysis_mode TEXT NOT NULL,
        model_name TEXT,
        incident_summary TEXT NOT NULL,
        severity TEXT NOT NULL,
        suspected_root_causes_json TEXT NOT NULL,
        supporting_event_ids_json TEXT NOT NULL,
        evidence_items_json TEXT NOT NULL,
        affected_functions_json TEXT NOT NULL,
        alternative_explanations_json TEXT NOT NULL,
        recommended_remediations_json TEXT NOT NULL,
        uncertainty_and_limitations TEXT NOT NULL,
        metadata_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (session_id) REFERENCES trace_sessions(session_id) ON DELETE CASCADE
    );

    CREATE INDEX IF NOT EXISTS idx_investigations_session ON ai_investigations(session_id);
    """,

    # Migration 3: Metrics, Anomalies, Security Findings, and Agent Actions
    """
    CREATE TABLE IF NOT EXISTS metric_samples (
        sample_id TEXT PRIMARY KEY,
        session_id TEXT,
        timestamp_utc TEXT NOT NULL,
        metric_name TEXT NOT NULL,
        value REAL NOT NULL,
        unit TEXT,
        environment TEXT NOT NULL,
        host_id TEXT NOT NULL,
        labels_json TEXT NOT NULL,
        created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_metrics_name ON metric_samples(metric_name, timestamp_utc);

    CREATE TABLE IF NOT EXISTS anomalies (
        anomaly_id TEXT PRIMARY KEY,
        session_id TEXT NOT NULL,
        timestamp_utc TEXT NOT NULL,
        anomaly_type TEXT NOT NULL,
        severity TEXT NOT NULL,
        score REAL NOT NULL,
        description TEXT NOT NULL,
        supporting_events_json TEXT NOT NULL,
        host_id TEXT NOT NULL,
        environment TEXT NOT NULL,
        created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_anomalies_session ON anomalies(session_id);

    CREATE TABLE IF NOT EXISTS security_findings (
        finding_id TEXT PRIMARY KEY,
        timestamp_utc TEXT NOT NULL,
        scanner_name TEXT NOT NULL,
        rule_id TEXT NOT NULL,
        severity TEXT NOT NULL,
        title TEXT NOT NULL,
        description TEXT NOT NULL,
        file_path TEXT,
        line_number INTEGER,
        remediation TEXT,
        metadata_json TEXT NOT NULL,
        created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS agent_actions (
        action_id TEXT PRIMARY KEY,
        timestamp_utc TEXT NOT NULL,
        agent_id TEXT NOT NULL,
        action_type TEXT NOT NULL,
        target TEXT NOT NULL,
        status TEXT NOT NULL,
        details_json TEXT NOT NULL,
        provenance TEXT NOT NULL,
        created_at TEXT NOT NULL
    );
    """,

    # Migration 4: NetWatch Sessions, Metric Categorization, and Enhanced Anomalies
    """
    CREATE TABLE IF NOT EXISTS netwatch_sessions (
        session_id TEXT PRIMARY KEY,
        host_id TEXT NOT NULL,
        environment TEXT NOT NULL,
        source_scope TEXT NOT NULL,
        pid INTEGER,
        interface TEXT,
        start_time_utc TEXT NOT NULL,
        end_time_utc TEXT,
        status TEXT DEFAULT 'ACTIVE',
        config_json TEXT NOT NULL,
        created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_nw_sessions_scope ON netwatch_sessions(source_scope, created_at);

    ALTER TABLE metric_samples ADD COLUMN source_scope TEXT DEFAULT 'LIVE';
    ALTER TABLE metric_samples ADD COLUMN metric_category TEXT DEFAULT 'SYSTEM';
    CREATE INDEX IF NOT EXISTS idx_metrics_session_ts ON metric_samples(session_id, timestamp_utc);

    ALTER TABLE anomalies ADD COLUMN metric_name TEXT;
    ALTER TABLE anomalies ADD COLUMN source_scope TEXT DEFAULT 'LIVE';
    ALTER TABLE anomalies ADD COLUMN observed_value REAL;
    ALTER TABLE anomalies ADD COLUMN expected_value REAL;
    ALTER TABLE anomalies ADD COLUMN detection_method TEXT DEFAULT 'THRESHOLD';
    ALTER TABLE anomalies ADD COLUMN supporting_samples_json TEXT DEFAULT '[]';
    ALTER TABLE anomalies ADD COLUMN labels_json TEXT DEFAULT '{}';
    CREATE INDEX IF NOT EXISTS idx_anomalies_sev_ts ON anomalies(session_id, severity, timestamp_utc);
    """,

    # Migration 5: DevSecOps Agent Runs, Enhanced Findings, Remediation Proposals, and Audit
    """
    CREATE TABLE IF NOT EXISTS agent_runs (
        run_id TEXT PRIMARY KEY,
        repository TEXT NOT NULL,
        commit_sha TEXT,
        mode TEXT NOT NULL,
        current_state TEXT NOT NULL,
        findings_count INTEGER DEFAULT 0,
        resolved_count INTEGER DEFAULT 0,
        token_usage INTEGER DEFAULT 0,
        tool_call_count INTEGER DEFAULT 0,
        pr_url TEXT,
        error_message TEXT,
        started_at_utc TEXT NOT NULL,
        completed_at_utc TEXT,
        state_history_json TEXT NOT NULL,
        created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_agent_runs_repo ON agent_runs(repository, started_at_utc);

    CREATE TABLE IF NOT EXISTS remediation_proposals (
        proposal_id TEXT PRIMARY KEY,
        run_id TEXT NOT NULL,
        finding_id TEXT NOT NULL,
        target_file TEXT NOT NULL,
        diff_patch TEXT NOT NULL,
        explanation TEXT NOT NULL,
        status TEXT NOT NULL,
        risk_level TEXT NOT NULL,
        requires_approval INTEGER NOT NULL,
        approver TEXT,
        approval_timestamp_utc TEXT,
        created_at_utc TEXT NOT NULL,
        FOREIGN KEY (run_id) REFERENCES agent_runs(run_id) ON DELETE CASCADE
    );
    CREATE INDEX IF NOT EXISTS idx_proposals_run ON remediation_proposals(run_id);
    CREATE INDEX IF NOT EXISTS idx_proposals_status ON remediation_proposals(status);

    CREATE TABLE IF NOT EXISTS tool_call_audits (
        call_id TEXT PRIMARY KEY,
        run_id TEXT NOT NULL,
        tool_name TEXT NOT NULL,
        arguments_redacted_json TEXT NOT NULL,
        result_summary TEXT NOT NULL,
        status TEXT NOT NULL,
        duration_ms REAL NOT NULL,
        timestamp_utc TEXT NOT NULL,
        FOREIGN KEY (run_id) REFERENCES agent_runs(run_id) ON DELETE CASCADE
    );
    CREATE INDEX IF NOT EXISTS idx_tool_audits_run ON tool_call_audits(run_id);

    ALTER TABLE security_findings ADD COLUMN fingerprint TEXT;
    ALTER TABLE security_findings ADD COLUMN repository TEXT DEFAULT 'Confluence';
    ALTER TABLE security_findings ADD COLUMN commit_sha TEXT;
    ALTER TABLE security_findings ADD COLUMN category TEXT DEFAULT 'CODE_VULNERABILITY';
    ALTER TABLE security_findings ADD COLUMN cve_id TEXT;
    ALTER TABLE security_findings ADD COLUMN cwe_id TEXT;
    ALTER TABLE security_findings ADD COLUMN evidence TEXT DEFAULT '';
    ALTER TABLE security_findings ADD COLUMN status TEXT DEFAULT 'OPEN';
    ALTER TABLE security_findings ADD COLUMN first_detected_utc TEXT;
    ALTER TABLE security_findings ADD COLUMN last_detected_utc TEXT;
    ALTER TABLE security_findings ADD COLUMN confidence REAL DEFAULT 1.0;
    ALTER TABLE security_findings ADD COLUMN provenance_json TEXT DEFAULT '{}';
    CREATE INDEX IF NOT EXISTS idx_findings_status_sev ON security_findings(status, severity);
    CREATE INDEX IF NOT EXISTS idx_findings_fingerprint ON security_findings(fingerprint);
    """
]

class DatabaseManager:
    def __init__(self, db_path: str = "confluence.db", auth_token: Optional[str] = None):
        db_path = str(db_path)
        self.remote = db_path.startswith("libsql://")
        self.db_path = str(db_path) if self.remote else str(Path(db_path).resolve())
        self.auth_token = auth_token or ""
        self._remote_local = threading.local()
        if self.remote:
            if not self.auth_token:
                raise ValueError("TURSO_AUTH_TOKEN is required for a libSQL database URL.")
        else:
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
            wal_conn = sqlite3.connect(self.db_path, timeout=30.0)
            try:
                wal_conn.execute("PRAGMA journal_mode=WAL;")
            finally:
                wal_conn.close()
        self._init_db()

    @contextmanager
    def get_connection(self):
        if self.remote:
            try:
                import libsql
            except ImportError as exc:
                raise RuntimeError("Remote libSQL requires the optional 'libsql' package.") from exc
            conn = getattr(self._remote_local, "connection", None)
            if conn is None:
                reconnect = lambda: libsql.connect(database=self.db_path, auth_token=self.auth_token)
                conn = _RemoteConnection(reconnect(), reconnect)
                self._remote_local.connection = conn
        else:
            conn = sqlite3.connect(self.db_path, timeout=30.0)
            conn.row_factory = sqlite3.Row
            # WAL mode is enabled once during initialization. Reissuing this
            # connection-wide journal-mode change on every request can block
            # concurrent readers (notably under TestClient and Windows SQLite).
            conn.execute("PRAGMA foreign_keys=ON;")
            conn.execute("PRAGMA synchronous=NORMAL;")
        try:
            yield conn
        except Exception:
            conn.rollback()
            raise
        finally:
            if not self.remote:
                conn.close()

    def _init_db(self):
        with self.get_connection() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS _migrations (
                    version INTEGER PRIMARY KEY,
                    applied_at TEXT NOT NULL
                );
            """)
            cur = conn.cursor()
            cur.execute("SELECT MAX(version) FROM _migrations")
            row = cur.fetchone()
            current_version = row[0] if row and row[0] is not None else 0

            for i, sql in enumerate(MIGRATIONS, start=1):
                if i > current_version:
                    logger.info(f"Applying database migration #{i}...")
                    if self.remote:
                        self._execute_remote_script(conn, sql)
                    else:
                        conn.executescript(sql)
                    conn.execute("INSERT INTO _migrations (version, applied_at) VALUES (?, ?);",
                                 (i, datetime.now(timezone.utc).isoformat()))
                    conn.commit()

    @staticmethod
    def _execute_remote_script(conn, script: str) -> None:
        statement = ""
        for line in script.splitlines(keepends=True):
            statement += line
            if sqlite3.complete_statement(statement):
                if statement.strip():
                    conn.execute(statement)
                statement = ""
        if statement.strip():
            raise ValueError("Incomplete SQL statement in database migration.")

    def save_session(self, session_data: Dict[str, Any]):
        now = datetime.now(timezone.utc).isoformat()
        with self.get_connection() as conn:
            conn.execute("""
                INSERT INTO trace_sessions (
                    session_id, host_id, environment, start_time_utc,
                    end_time_utc, total_events, leak_count, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(session_id) DO UPDATE SET
                    end_time_utc=excluded.end_time_utc,
                    total_events=excluded.total_events,
                    leak_count=excluded.leak_count,
                    status=excluded.status;
            """, (
                session_data["session_id"],
                session_data.get("host_id", "localhost"),
                session_data.get("environment", "linux_wsl2"),
                session_data.get("start_time_utc", now),
                session_data.get("end_time_utc"),
                session_data.get("total_events", 0),
                session_data.get("leak_count", 0),
                session_data.get("status", "COMPLETED"),
                now
            ))
            conn.commit()

    def get_session(self, session_id: str) -> Optional[Dict[str, Any]]:
        with self.get_connection() as conn:
            cur = conn.cursor()
            cur.execute("SELECT * FROM trace_sessions WHERE session_id = ?", (session_id,))
            row = cur.fetchone()
            return dict(row) if row else None

    def list_sessions(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self.get_connection() as conn:
            cur = conn.cursor()
            cur.execute("SELECT * FROM trace_sessions ORDER BY start_time_utc DESC LIMIT ?", (limit,))
            return [dict(r) for r in cur.fetchall()]

    def save_events_batch(self, events: List[Dict[str, Any]]):
        if not events:
            return
        now = datetime.now(timezone.utc).isoformat()
        records = []
        sessions_to_touch = {}

        for ev in events:
            sid = ev["session_id"]
            if sid not in sessions_to_touch:
                sessions_to_touch[sid] = {
                    "session_id": sid,
                    "host_id": ev.get("host_id", "localhost"),
                    "environment": ev.get("environment", "linux_wsl2"),
                    "start_time_utc": ev.get("timestamp_utc", now),
                    "total_events": 0,
                    "leak_count": 0
                }
            sessions_to_touch[sid]["total_events"] += 1
            if ev.get("event_type") == "MEMORY_LEAK":
                sessions_to_touch[sid]["leak_count"] += 1

            records.append((
                ev["event_id"],
                ev["session_id"],
                ev.get("sequence_number", 0),
                ev.get("timestamp_utc", now),
                ev.get("timestamp_us", 0),
                ev.get("monotonic_ns", 0),
                ev.get("pid", 0),
                ev.get("tid", 0),
                ev.get("environment", "linux_wsl2"),
                ev.get("host_id", "localhost"),
                ev.get("event_type", "LOG"),
                json.dumps(ev.get("payload", {})),
                now
            ))

        with self.get_connection() as conn:
            for s in sessions_to_touch.values():
                conn.execute("""
                    INSERT INTO trace_sessions (session_id, host_id, environment, start_time_utc, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(session_id) DO NOTHING;
                """, (s["session_id"], s["host_id"], s["environment"], s["start_time_utc"], now))

            conn.executemany("""
                INSERT INTO trace_events (
                    event_id, session_id, sequence_number, timestamp_utc, timestamp_us,
                    monotonic_ns, pid, tid, environment, host_id, event_type, payload_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(event_id) DO NOTHING;
            """, records)

            for sid, stats in sessions_to_touch.items():
                conn.execute("""
                    UPDATE trace_sessions
                    SET total_events = total_events + ?,
                        leak_count = leak_count + ?
                    WHERE session_id = ?;
                """, (stats["total_events"], stats["leak_count"], sid))

            conn.commit()

    def get_events_by_session(self, session_id: str, limit: int = 5000) -> List[Dict[str, Any]]:
        with self.get_connection() as conn:
            cur = conn.cursor()
            cur.execute("""
                SELECT * FROM trace_events
                WHERE session_id = ?
                ORDER BY sequence_number ASC
                LIMIT ?;
            """, (session_id, limit))
            results = []
            for row in cur.fetchall():
                d = dict(row)
                d["payload"] = json.loads(d["payload_json"])
                del d["payload_json"]
                results.append(d)
            return results

    def save_investigation(self, inv_dict: Dict[str, Any]):
        now = datetime.now(timezone.utc).isoformat()
        with self.get_connection() as conn:
            # Ensure session exists in trace_sessions to satisfy foreign key constraint
            conn.execute("""
                INSERT OR IGNORE INTO trace_sessions (
                    session_id, host_id, environment, start_time_utc, status, created_at
                ) VALUES (?, 'telemetry-host', 'network', ?, 'COMPLETED', ?);
            """, (inv_dict["session_id"], now, now))

            conn.execute("""
                INSERT INTO ai_investigations (
                    investigation_id, session_id, timestamp_utc, analysis_mode,
                    model_name, incident_summary, severity, suspected_root_causes_json,
                    supporting_event_ids_json, evidence_items_json, affected_functions_json,
                    alternative_explanations_json, recommended_remediations_json,
                    uncertainty_and_limitations, metadata_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(investigation_id) DO UPDATE SET
                    incident_summary=excluded.incident_summary,
                    severity=excluded.severity,
                    suspected_root_causes_json=excluded.suspected_root_causes_json;
            """, (
                inv_dict["investigation_id"],
                inv_dict["session_id"],
                inv_dict.get("timestamp_utc", now),
                inv_dict.get("analysis_mode", "rule_based_offline"),
                inv_dict.get("model_name"),
                inv_dict["incident_summary"],
                inv_dict["severity"],
                json.dumps(inv_dict.get("suspected_root_causes", [])),
                json.dumps(inv_dict.get("supporting_event_ids", [])),
                json.dumps(inv_dict.get("evidence_items", [])),
                json.dumps(inv_dict.get("affected_functions", [])),
                json.dumps(inv_dict.get("alternative_explanations", [])),
                json.dumps(inv_dict.get("recommended_remediations", [])),
                inv_dict.get("uncertainty_and_limitations", ""),
                json.dumps(inv_dict.get("metadata", {})),
                now
            ))
            conn.commit()

    def get_investigation(self, investigation_id: str) -> Optional[Dict[str, Any]]:
        with self.get_connection() as conn:
            cur = conn.cursor()
            cur.execute("SELECT * FROM ai_investigations WHERE investigation_id = ?", (investigation_id,))
            row = cur.fetchone()
            if not row:
                return None
            d = dict(row)
            d["suspected_root_causes"] = json.loads(d["suspected_root_causes_json"])
            d["supporting_event_ids"] = json.loads(d["supporting_event_ids_json"])
            d["evidence_items"] = json.loads(d["evidence_items_json"])
            d["affected_functions"] = json.loads(d["affected_functions_json"])
            d["alternative_explanations"] = json.loads(d["alternative_explanations_json"])
            d["recommended_remediations"] = json.loads(d["recommended_remediations_json"])
            d["metadata"] = json.loads(d["metadata_json"])
            return d

    def get_latest_investigation_by_session(self, session_id: str) -> Optional[Dict[str, Any]]:
        with self.get_connection() as conn:
            cur = conn.cursor()
            cur.execute("""
                SELECT * FROM ai_investigations
                WHERE session_id = ?
                ORDER BY timestamp_utc DESC LIMIT 1;
            """, (session_id,))
            row = cur.fetchone()
            if not row:
                return None
            d = dict(row)
            d["suspected_root_causes"] = json.loads(d["suspected_root_causes_json"])
            d["supporting_event_ids"] = json.loads(d["supporting_event_ids_json"])
            d["evidence_items"] = json.loads(d["evidence_items_json"])
            d["affected_functions"] = json.loads(d["affected_functions_json"])
            d["alternative_explanations"] = json.loads(d["alternative_explanations_json"])
            d["recommended_remediations"] = json.loads(d["recommended_remediations_json"])
            d["metadata"] = json.loads(d["metadata_json"])
            return d

    def purge_expired_data(self, retention_days: int = 14, max_events: int = 500000) -> Dict[str, int]:
        cutoff_date = (datetime.now(timezone.utc) - timedelta(days=retention_days)).isoformat()
        deleted_by_age = 0
        deleted_by_cap = 0

        with self.get_connection() as conn:
            # 1. Delete events older than retention_days
            cur = conn.cursor()
            cur.execute("DELETE FROM trace_events WHERE timestamp_utc < ?", (cutoff_date,))
            deleted_by_age = cur.rowcount

            # 2. Enforce maximum events capacity
            cur.execute("SELECT COUNT(*) FROM trace_events;")
            count = cur.fetchone()[0]
            if count > max_events:
                excess = count - max_events
                cur.execute("""
                    DELETE FROM trace_events
                    WHERE event_id IN (
                        SELECT event_id FROM trace_events
                        ORDER BY timestamp_us ASC LIMIT ?
                    );
                """, (excess,))
                deleted_by_cap = cur.rowcount

            conn.commit()

        return {
            "deleted_by_age": deleted_by_age,
            "deleted_by_capacity": deleted_by_cap
        }

    # ── NetWatch Collector Sessions & Metrics ──────────────────────────────

    def register_netwatch_session(self, session_data: Dict[str, Any]) -> str:
        now = datetime.now(timezone.utc).isoformat()
        session_id = session_data.get("session_id") or f"nw-{int(datetime.now(timezone.utc).timestamp())}"
        with self.get_connection() as conn:
            conn.execute("""
                INSERT INTO netwatch_sessions (
                    session_id, host_id, environment, source_scope, pid, interface,
                    start_time_utc, end_time_utc, status, config_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(session_id) DO UPDATE SET
                    end_time_utc=excluded.end_time_utc,
                    status=excluded.status;
            """, (
                session_id,
                session_data.get("host_id", "localhost"),
                session_data.get("environment", "linux_wsl2"),
                session_data.get("source_scope", "LIVE"),
                session_data.get("pid"),
                session_data.get("interface"),
                session_data.get("start_time_utc", now),
                session_data.get("end_time_utc"),
                session_data.get("status", "ACTIVE"),
                json.dumps(session_data.get("config", {})),
                now
            ))
            conn.commit()
        return session_id

    def get_netwatch_session(self, session_id: str) -> Optional[Dict[str, Any]]:
        with self.get_connection() as conn:
            cur = conn.cursor()
            cur.execute("SELECT * FROM netwatch_sessions WHERE session_id = ?", (session_id,))
            row = cur.fetchone()
            if not row:
                return None
            result = dict(row)
            result["config"] = json.loads(result.pop("config_json") or "{}")
            return result

    def update_netwatch_session_status(self, session_id: str, new_status: str) -> bool:
        ended_at = datetime.now(timezone.utc).isoformat() if new_status in {"COMPLETED", "FAILED", "STOPPED"} else None
        with self.get_connection() as conn:
            cur = conn.execute(
                "UPDATE netwatch_sessions SET status = ?, end_time_utc = COALESCE(?, end_time_utc) WHERE session_id = ?",
                (new_status, ended_at, session_id),
            )
            conn.commit()
            return cur.rowcount > 0

    def mark_interrupted_replays_failed(self) -> int:
        with self.get_connection() as conn:
            cur = conn.execute(
                "UPDATE netwatch_sessions SET status = 'FAILED', end_time_utc = ? "
                "WHERE source_scope = 'CISCO_REPLAY' AND status IN ('ACTIVE', 'PAUSED')",
                (datetime.now(timezone.utc).isoformat(),),
            )
            conn.commit()
            return cur.rowcount

    def list_netwatch_sessions(self, source_scope: Optional[str] = None, limit: int = 50) -> List[Dict[str, Any]]:
        with self.get_connection() as conn:
            cur = conn.cursor()
            if source_scope:
                cur.execute("SELECT * FROM netwatch_sessions WHERE source_scope = ? ORDER BY created_at DESC LIMIT ?", (source_scope, limit))
            else:
                cur.execute("SELECT * FROM netwatch_sessions ORDER BY created_at DESC LIMIT ?", (limit,))
            rows = cur.fetchall()
            results = []
            for r in rows:
                d = dict(r)
                d["config"] = json.loads(d["config_json"])
                results.append(d)
            return results

    def save_metric_samples_batch(self, samples: List[Dict[str, Any]]) -> int:
        if not samples:
            return 0
        now = datetime.now(timezone.utc).isoformat()
        records = []
        for s in samples:
            records.append((
                s.get("sample_id"),
                s.get("session_id"),
                s.get("timestamp_utc", now),
                s.get("metric_name"),
                float(s.get("value", 0.0)),
                s.get("unit", ""),
                s.get("source_scope", "LIVE"),
                s.get("metric_category", "SYSTEM"),
                s.get("environment", "linux_wsl2"),
                s.get("host_id", "localhost"),
                json.dumps(s.get("labels", {})),
                now
            ))
        with self.get_connection() as conn:
            conn.executemany("""
                INSERT OR IGNORE INTO metric_samples (
                    sample_id, session_id, timestamp_utc, metric_name, value, unit,
                    source_scope, metric_category, environment, host_id, labels_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, records)
            conn.commit()
        return len(records)

    def get_metric_samples(
        self,
        session_id: Optional[str] = None,
        metric_name: Optional[str] = None,
        source_scope: Optional[str] = None,
        limit: int = 500,
        offset: int = 0,
        downsample_step: int = 1,
        after_timestamp: Optional[str] = None,
        after_sample_id: str = ""
    ) -> List[Dict[str, Any]]:
        query = "SELECT * FROM metric_samples WHERE 1=1"
        params: List[Any] = []
        if session_id:
            query += " AND session_id = ?"
            params.append(session_id)
        if metric_name:
            query += " AND metric_name = ?"
            params.append(metric_name)
        if source_scope:
            query += " AND source_scope = ?"
            params.append(source_scope)
        if after_timestamp:
            query += " AND (timestamp_utc > ? OR (timestamp_utc = ? AND sample_id > ?))"
            params.extend([after_timestamp, after_timestamp, after_sample_id])
        query += " ORDER BY timestamp_utc ASC, sample_id ASC LIMIT ? OFFSET ?"
        params.extend([limit, offset])

        with self.get_connection() as conn:
            cur = conn.cursor()
            cur.execute(query, params)
            rows = cur.fetchall()
            results = []
            for i, r in enumerate(rows):
                if downsample_step > 1 and (i % downsample_step != 0):
                    continue
                d = dict(r)
                d["labels"] = json.loads(d["labels_json"])
                results.append(d)
            return results

    def get_latest_metrics_snapshot(self, session_id: str) -> Dict[str, Any]:
        with self.get_connection() as conn:
            cur = conn.cursor()
            cur.execute("""
                SELECT m.* FROM metric_samples m
                INNER JOIN (
                    SELECT metric_name, MAX(timestamp_utc) as max_ts
                    FROM metric_samples
                    WHERE session_id = ?
                    GROUP BY metric_name
                ) latest ON m.metric_name = latest.metric_name AND m.timestamp_utc = latest.max_ts
                WHERE m.session_id = ?;
            """, (session_id, session_id))
            rows = cur.fetchall()
            snapshot = {}
            for r in rows:
                d = dict(r)
                d["labels"] = json.loads(d["labels_json"])
                snapshot[d["metric_name"]] = d
            return snapshot

    def save_anomaly_events(self, anomalies: List[Dict[str, Any]]) -> int:
        if not anomalies:
            return 0
        now = datetime.now(timezone.utc).isoformat()
        records = []
        for a in anomalies:
            records.append((
                a.get("anomaly_id"),
                a.get("session_id", "session"),
                a.get("timestamp_utc", now),
                a.get("anomaly_type", "ANOMALY"),
                a.get("metric_name"),
                a.get("source_scope", "LIVE"),
                a.get("observed_value"),
                a.get("expected_value"),
                a.get("detection_method", "THRESHOLD"),
                a.get("severity", "MEDIUM"),
                float(a.get("score", 0.5)),
                a.get("description", ""),
                json.dumps(a.get("supporting_event_ids", [])),
                json.dumps(a.get("supporting_sample_ids", [])),
                a.get("host_id", "localhost"),
                a.get("environment", "linux_wsl2"),
                json.dumps(a.get("labels", {})),
                now
            ))
        with self.get_connection() as conn:
            conn.executemany("""
                INSERT OR IGNORE INTO anomalies (
                    anomaly_id, session_id, timestamp_utc, anomaly_type, metric_name, source_scope,
                    observed_value, expected_value, detection_method, severity, score, description,
                    supporting_events_json, supporting_samples_json, host_id, environment, labels_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, records)
            conn.commit()
        return len(records)

    def get_anomalies(
        self,
        session_id: Optional[str] = None,
        severity: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
        public_only: bool = False,
    ) -> List[Dict[str, Any]]:
        query = "SELECT anomalies.*"
        if public_only:
            query += ", netwatch_sessions.config_json AS session_config_json"
        query += " FROM anomalies"
        if public_only:
            query += " JOIN netwatch_sessions ON netwatch_sessions.session_id = anomalies.session_id"
        query += " WHERE 1=1"
        params: List[Any] = []
        if session_id:
            query += " AND anomalies.session_id = ?"
            params.append(session_id)
        if severity:
            query += " AND anomalies.severity = ?"
            params.append(severity)
        query += " ORDER BY anomalies.timestamp_utc DESC LIMIT ? OFFSET ?"
        params.extend([1000 if public_only else limit, 0 if public_only else offset])

        with self.get_connection() as conn:
            cur = conn.cursor()
            cur.execute(query, params)
            rows = cur.fetchall()
            results = []
            for r in rows:
                d = dict(r)
                if public_only:
                    config = json.loads(d.pop("session_config_json") or "{}")
                    if config.get("public_demo") is not True:
                        continue
                d["supporting_events"] = json.loads(d.get("supporting_events_json") or "[]")
                d["supporting_samples"] = json.loads(d.get("supporting_samples_json") or "[]")
                d["labels"] = json.loads(d.get("labels_json") or "{}")
                results.append(d)
            return results[offset:offset + limit] if public_only else results

    def get_anomaly_by_id(self, anomaly_id: str) -> Optional[Dict[str, Any]]:
        with self.get_connection() as conn:
            cur = conn.cursor()
            cur.execute("SELECT * FROM anomalies WHERE anomaly_id = ?", (anomaly_id,))
            row = cur.fetchone()
            if not row:
                return None
            d = dict(row)
            d["supporting_events"] = json.loads(d.get("supporting_events_json") or "[]")
            d["supporting_samples"] = json.loads(d.get("supporting_samples_json") or "[]")
            d["labels"] = json.loads(d.get("labels_json") or "{}")
            return d

    # ── DevSecOps Security Findings & Agent Persistence ───────────────────

    def save_security_findings_batch(self, findings: List[Dict[str, Any]]) -> int:
        if not findings:
            return 0
        now = datetime.now(timezone.utc).isoformat()
        records = []
        for f in findings:
            fingerprint = f.get("fingerprint")
            if not fingerprint:
                key = "{}:{}:{}:{}:{}".format(
                    f.get("scanner_name", ""), f.get("rule_id", ""), f.get("file_path") or "",
                    f.get("line_number") or 0, f.get("cve_id") or "",
                )
                fingerprint = hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]
            first_detected = f.get("first_detected_utc") or now
            records.append((
                f.get("finding_id"),
                f.get("timestamp_utc", now),
                f.get("scanner_name"),
                f.get("rule_id"),
                f.get("severity", "MEDIUM"),
                f.get("title", ""),
                f.get("description", ""),
                f.get("file_path"),
                f.get("line_number"),
                f.get("remediation"),
                json.dumps(f.get("metadata", {})),
                now,
                fingerprint,
                f.get("repository", "Confluence"),
                f.get("commit_sha"),
                f.get("category", "CODE_VULNERABILITY"),
                f.get("cve_id"),
                f.get("cwe_id"),
                f.get("evidence", ""),
                f.get("status", "OPEN"),
                first_detected,
                now,
                float(f.get("confidence", 1.0)),
                json.dumps(f.get("provenance", {}))
            ))

        with self.get_connection() as conn:
            conn.executemany("""
                INSERT INTO security_findings (
                    finding_id, timestamp_utc, scanner_name, rule_id, severity,
                    title, description, file_path, line_number, remediation,
                    metadata_json, created_at, fingerprint, repository, commit_sha,
                    category, cve_id, cwe_id, evidence, status,
                    first_detected_utc, last_detected_utc, confidence, provenance_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(finding_id) DO UPDATE SET
                    last_detected_utc=excluded.last_detected_utc,
                    status=excluded.status,
                    evidence=excluded.evidence;
            """, records)
            conn.commit()
        return len(records)

    def get_security_findings(
        self,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        scanner_name: Optional[str] = None,
        repository: Optional[str] = None,
        category: Optional[str] = None,
        limit: int = 100,
        offset: int = 0
    ) -> List[Dict[str, Any]]:
        query = "SELECT * FROM security_findings WHERE 1=1"
        params: List[Any] = []
        if status:
            query += " AND status = ?"
            params.append(status)
        if severity:
            query += " AND severity = ?"
            params.append(severity)
        if scanner_name:
            query += " AND scanner_name = ?"
            params.append(scanner_name)
        if repository:
            query += " AND repository = ?"
            params.append(repository)
        if category:
            query += " AND category = ?"
            params.append(category)
        query += " ORDER BY timestamp_utc DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])

        with self.get_connection() as conn:
            cur = conn.cursor()
            cur.execute(query, params)
            rows = cur.fetchall()
            results = []
            for r in rows:
                d = dict(r)
                d["metadata"] = json.loads(d.get("metadata_json") or "{}")
                d["provenance"] = json.loads(d.get("provenance_json") or "{}")
                results.append(d)
            return results

    def get_security_finding_by_id(self, finding_id: str) -> Optional[Dict[str, Any]]:
        with self.get_connection() as conn:
            cur = conn.cursor()
            cur.execute("SELECT * FROM security_findings WHERE finding_id = ?", (finding_id,))
            row = cur.fetchone()
            if not row:
                return None
            d = dict(row)
            d["metadata"] = json.loads(d.get("metadata_json") or "{}")
            d["provenance"] = json.loads(d.get("provenance_json") or "{}")
            return d

    def update_finding_status(self, finding_id: str, new_status: str) -> bool:
        now = datetime.now(timezone.utc).isoformat()
        with self.get_connection() as conn:
            cur = conn.cursor()
            cur.execute("UPDATE security_findings SET status = ?, last_detected_utc = ? WHERE finding_id = ?",
                        (new_status, now, finding_id))
            conn.commit()
            return cur.rowcount > 0

    def save_security_finding(self, finding: Dict[str, Any]) -> None:
        """Convenience wrapper to save a single security finding."""
        self.save_security_findings_batch([finding])

    def create_agent_run(self, run_dict: Dict[str, Any]) -> str:
        now = datetime.now(timezone.utc).isoformat()
        run_id = run_dict.get("run_id") or str(uuid.uuid4())
        with self.get_connection() as conn:
            conn.execute("""
                INSERT INTO agent_runs (
                    run_id, repository, commit_sha, mode, current_state, findings_count,
                    resolved_count, token_usage, tool_call_count, pr_url, error_message,
                    started_at_utc, completed_at_utc, state_history_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                run_id,
                run_dict.get("repository", "Confluence"),
                run_dict.get("commit_sha"),
                run_dict.get("mode", "APPROVAL_GATED"),
                run_dict.get("current_state", "TRIGGER"),
                run_dict.get("findings_count", 0),
                run_dict.get("resolved_count", 0),
                run_dict.get("token_usage", 0),
                run_dict.get("tool_call_count", 0),
                run_dict.get("pr_url"),
                run_dict.get("error_message"),
                run_dict.get("started_at_utc", now),
                run_dict.get("completed_at_utc"),
                json.dumps(run_dict.get("state_history", [])),
                now
            ))
            conn.commit()
        return run_id

    def update_agent_run(self, run_id: str, updates: Dict[str, Any]):
        fields = []
        vals = []
        for k, v in updates.items():
            if k == "state_history":
                fields.append("state_history_json = ?")
                vals.append(json.dumps(v))
            else:
                fields.append(f"{k} = ?")
                vals.append(v)
        if not fields:
            return
        vals.append(run_id)
        with self.get_connection() as conn:
            conn.execute(f"UPDATE agent_runs SET {', '.join(fields)} WHERE run_id = ?", vals)
            conn.commit()

    def get_agent_run(self, run_id: str) -> Optional[Dict[str, Any]]:
        with self.get_connection() as conn:
            cur = conn.cursor()
            cur.execute("SELECT * FROM agent_runs WHERE run_id = ?", (run_id,))
            row = cur.fetchone()
            if not row:
                return None
            d = dict(row)
            d["state_history"] = json.loads(d.get("state_history_json") or "[]")
            return d

    def list_agent_runs(self, repository: Optional[str] = None, limit: int = 50) -> List[Dict[str, Any]]:
        query = "SELECT * FROM agent_runs WHERE 1=1"
        params: List[Any] = []
        if repository:
            query += " AND repository = ?"
            params.append(repository)
        query += " ORDER BY started_at_utc DESC LIMIT ?"
        params.append(limit)

        with self.get_connection() as conn:
            cur = conn.cursor()
            cur.execute(query, params)
            rows = cur.fetchall()
            results = []
            for r in rows:
                d = dict(r)
                d["state_history"] = json.loads(d.get("state_history_json") or "[]")
                results.append(d)
            return results

    def save_tool_call_audit(self, run_id: str, audit: Dict[str, Any]):
        now = datetime.now(timezone.utc).isoformat()
        call_id = audit.get("call_id") or str(uuid.uuid4())
        with self.get_connection() as conn:
            conn.execute("""
                INSERT OR IGNORE INTO agent_runs (
                    run_id, repository, mode, current_state, started_at_utc, created_at, state_history_json
                ) VALUES (?, 'Confluence', 'APPROVAL_GATED', 'INVESTIGATE', ?, ?, '[]');
            """, (run_id, now, now))

            conn.execute("""
                INSERT INTO tool_call_audits (
                    call_id, run_id, tool_name, arguments_redacted_json,
                    result_summary, status, duration_ms, timestamp_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                call_id,
                run_id,
                audit.get("tool_name", "unknown_tool"),
                json.dumps(audit.get("arguments_redacted", {})),
                audit.get("result_summary", ""),
                audit.get("status", "SUCCESS"),
                float(audit.get("duration_ms", 0.0)),
                audit.get("timestamp_utc", now)
            ))
            conn.commit()

    def get_run_timeline(self, run_id: str) -> List[Dict[str, Any]]:
        with self.get_connection() as conn:
            cur = conn.cursor()
            cur.execute("""
                SELECT * FROM tool_call_audits
                WHERE run_id = ?
                ORDER BY timestamp_utc ASC;
            """, (run_id,))
            rows = cur.fetchall()
            results = []
            for r in rows:
                d = dict(r)
                d["arguments_redacted"] = json.loads(d.get("arguments_redacted_json") or "{}")
                results.append(d)
            return results

    def create_remediation_proposal(self, prop: Dict[str, Any]) -> str:
        now = datetime.now(timezone.utc).isoformat()
        pid = prop.get("proposal_id") or str(uuid.uuid4())
        run_id = prop.get("run_id") or f"run-{uuid.uuid4()[:8]}"
        with self.get_connection() as conn:
            # Ensure agent_run exists to satisfy foreign key
            conn.execute("""
                INSERT OR IGNORE INTO agent_runs (
                    run_id, repository, mode, current_state, started_at_utc, created_at, state_history_json
                ) VALUES (?, 'Confluence', 'APPROVAL_GATED', 'PLAN', ?, ?, '[]');
            """, (run_id, now, now))

            conn.execute("""
                INSERT INTO remediation_proposals (
                    proposal_id, run_id, finding_id, target_file, diff_patch,
                    explanation, status, risk_level, requires_approval,
                    approver, approval_timestamp_utc, created_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                pid,
                run_id,
                prop.get("finding_id"),
                prop.get("target_file"),
                prop.get("diff_patch", ""),
                prop.get("explanation", ""),
                prop.get("status", "PENDING_APPROVAL"),
                prop.get("risk_level", "MEDIUM"),
                1 if prop.get("requires_approval", True) else 0,
                prop.get("approver"),
                prop.get("approval_timestamp_utc"),
                now
            ))
            conn.commit()
        return pid

    def update_proposal_status(self, proposal_id: str, new_status: str, approver: Optional[str] = None):
        now = datetime.now(timezone.utc).isoformat()
        with self.get_connection() as conn:
            conn.execute("""
                UPDATE remediation_proposals
                SET status = ?, approver = ?, approval_timestamp_utc = ?
                WHERE proposal_id = ?;
            """, (new_status, approver, now if new_status in ("APPROVED", "REJECTED") else None, proposal_id))
            conn.commit()

    def claim_approved_proposal(self, proposal_id: str) -> bool:
        """Atomically reserves an approved proposal for exactly one executor."""
        with self.get_connection() as conn:
            cur = conn.execute(
                "UPDATE remediation_proposals SET status = 'APPLYING' WHERE proposal_id = ? AND status = 'APPROVED'",
                (proposal_id,),
            )
            conn.commit()
            return cur.rowcount == 1

    def get_remediation_proposals(
        self,
        run_id: Optional[str] = None,
        status: Optional[str] = None,
        limit: int = 50
    ) -> List[Dict[str, Any]]:
        query = "SELECT * FROM remediation_proposals WHERE 1=1"
        params: List[Any] = []
        if run_id:
            query += " AND run_id = ?"
            params.append(run_id)
        if status:
            query += " AND status = ?"
            params.append(status)
        query += " ORDER BY created_at_utc DESC LIMIT ?"
        params.append(limit)

        with self.get_connection() as conn:
            cur = conn.cursor()
            cur.execute(query, params)
            rows = cur.fetchall()
            return [dict(r) for r in rows]

# Alias for compatibility with SecureOps engine
Database = DatabaseManager

