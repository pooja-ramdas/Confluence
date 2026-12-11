import pytest
import tempfile
import os
from pathlib import Path
from shared.database.db import DatabaseManager

@pytest.fixture
def temp_db():
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    db = DatabaseManager(path)
    yield db
    if os.path.exists(path):
        os.remove(path)

def test_db_wal_mode_and_migrations(temp_db):
    with temp_db.get_connection() as conn:
        cur = conn.cursor()
        cur.execute("PRAGMA journal_mode;")
        mode = cur.fetchone()[0]
        assert mode.lower() == "wal"

        cur.execute("SELECT COUNT(*) FROM _migrations;")
        migrations_count = cur.fetchone()[0]
        assert migrations_count >= 3

def test_database_manager_accepts_pathlib_path(tmp_path):
    db = DatabaseManager(tmp_path / "path.db")
    assert not db.remote
    assert Path(db.db_path) == (tmp_path / "path.db").resolve()

def test_libsql_connection_is_reused_within_worker(monkeypatch):
    import sys
    from types import SimpleNamespace
    from unittest.mock import Mock

    connection = Mock()
    connect = Mock(return_value=connection)
    monkeypatch.setitem(sys.modules, "libsql", SimpleNamespace(connect=connect))
    monkeypatch.setattr(DatabaseManager, "_init_db", lambda self: None)
    db = DatabaseManager("libsql://example.turso.io", auth_token="test-token")
    with db.get_connection() as first:
        assert first.execute("SELECT 1")
    with db.get_connection() as second:
        assert second.execute("SELECT 1")
    assert connect.call_count == 1
    connection.close.assert_not_called()

def test_metric_samples_can_be_read_incrementally(temp_db):
    sid = "incremental-sse"
    base = {
        "session_id": sid,
        "unit": "percent",
        "source_scope": "LIVE",
        "metric_category": "SYSTEM",
        "environment": "test",
        "host_id": "host",
        "labels": {},
    }
    temp_db.save_metric_samples_batch([
        dict(base, sample_id="a", timestamp_utc="2026-01-01T00:00:00Z", metric_name="cpu", value=1),
        dict(base, sample_id="b", timestamp_utc="2026-01-01T00:00:00Z", metric_name="mem", value=2),
        dict(base, sample_id="c", timestamp_utc="2026-01-01T00:00:01Z", metric_name="cpu", value=3),
    ])
    assert [x["sample_id"] for x in temp_db.get_metric_samples(session_id=sid, after_timestamp="2026-01-01T00:00:00Z", after_sample_id="a")] == ["b", "c"]

def test_replay_lifecycle_state_is_persisted(temp_db):
    sid = temp_db.register_netwatch_session({
        "session_id": "persistent-replay",
        "source_scope": "CISCO_REPLAY",
        "environment": "cisco_testbed",
        "status": "ACTIVE",
    })
    assert temp_db.get_netwatch_session(sid)["status"] == "ACTIVE"
    assert temp_db.update_netwatch_session_status(sid, "PAUSED")
    assert temp_db.get_netwatch_session(sid)["status"] == "PAUSED"
    assert temp_db.mark_interrupted_replays_failed() == 1
    assert temp_db.get_netwatch_session(sid)["status"] == "FAILED"

def test_session_and_events_persistence(temp_db):
    session_id = "sess-db-test-001"
    temp_db.save_session({
        "session_id": session_id,
        "host_id": "test-host",
        "environment": "linux_wsl2",
        "total_events": 0
    })

    sess = temp_db.get_session(session_id)
    assert sess is not None
    assert sess["session_id"] == session_id

    events = [
        {
            "event_id": f"ev-{i}",
            "session_id": session_id,
            "sequence_number": i,
            "timestamp_utc": "2026-11-30T12:00:00Z",
            "timestamp_us": 1700000000000000 + i,
            "monotonic_ns": 1000 * i,
            "pid": 100,
            "tid": 100,
            "environment": "linux_wsl2",
            "host_id": "test-host",
            "event_type": "FUNCTION_ENTER",
            "payload": {"function": f"task_{i}", "file": "main.c", "line": 10}
        }
        for i in range(1, 6)
    ]
    temp_db.save_events_batch(events)

    retrieved = temp_db.get_events_by_session(session_id)
    assert len(retrieved) == 5
    assert retrieved[0]["event_id"] == "ev-1"
    assert retrieved[0]["payload"]["function"] == "task_1"

def test_bounded_retention_purge(temp_db):
    session_id = "sess-retention"
    events = [
        {
            "event_id": f"ev-old-{i}",
            "session_id": session_id,
            "sequence_number": i,
            "timestamp_utc": "2020-01-01T00:00:00Z", # Old date
            "timestamp_us": 1000000 + i,
            "monotonic_ns": 1000 * i,
            "pid": 100,
            "tid": 100,
            "environment": "linux_wsl2",
            "host_id": "test-host",
            "event_type": "LOG",
            "payload": {"message": f"Old log {i}"}
        }
        for i in range(10)
    ]
    temp_db.save_events_batch(events)
    res = temp_db.purge_expired_data(retention_days=14, max_events=1000)
    assert res["deleted_by_age"] == 10
