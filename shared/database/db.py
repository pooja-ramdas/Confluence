"""
Thread-safe SQLite database manager with WAL mode, migrations, indexing, and retention purging.
"""

import sqlite3
import json
import logging
from pathlib import Path
from typing import List, Dict, Any, Optional
from datetime import datetime, timedelta, timezone

logger = logging.getLogger("confluence.database")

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
    """
]

class DatabaseManager:
    def __init__(self, db_path: str = "confluence.db"):
        self.db_path = str(Path(db_path).resolve())
        # Ensure parent directory exists
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def get_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        # Enable WAL mode, foreign keys, and synchronous normal
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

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
                    conn.executescript(sql)
                    conn.execute("INSERT INTO _migrations (version, applied_at) VALUES (?, ?);",
                                 (i, datetime.now(timezone.utc).isoformat()))
                    conn.commit()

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
        downsample_step: int = 1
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
        query += " ORDER BY timestamp_utc ASC LIMIT ? OFFSET ?"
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
        offset: int = 0
    ) -> List[Dict[str, Any]]:
        query = "SELECT * FROM anomalies WHERE 1=1"
        params: List[Any] = []
        if session_id:
            query += " AND session_id = ?"
            params.append(session_id)
        if severity:
            query += " AND severity = ?"
            params.append(severity)
        query += " ORDER BY timestamp_utc DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])

        with self.get_connection() as conn:
            cur = conn.cursor()
            cur.execute(query, params)
            rows = cur.fetchall()
            results = []
            for r in rows:
                d = dict(r)
                d["supporting_events"] = json.loads(d.get("supporting_events_json") or "[]")
                d["supporting_samples"] = json.loads(d.get("supporting_samples_json") or "[]")
                d["labels"] = json.loads(d.get("labels_json") or "{}")
                results.append(d)
            return results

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
