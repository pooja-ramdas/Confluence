import pytest

libsql = pytest.importorskip("libsql")

from shared.database.db import DatabaseManager, MIGRATIONS, _RemoteConnection


def test_remote_database_requires_auth_token():
    with pytest.raises(ValueError, match="TURSO_AUTH_TOKEN is required"):
        DatabaseManager("libsql://demo.turso.io")


def test_libsql_migrations_and_mapping_rows():
    connection = _RemoteConnection(
        libsql.connect(":memory:"), lambda: libsql.connect(":memory:")
    )
    try:
        for migration in MIGRATIONS:
            DatabaseManager._execute_remote_script(connection, migration)

        connection.execute(
            "INSERT INTO trace_sessions (session_id, host_id, environment, start_time_utc, created_at) VALUES (?, ?, ?, ?, ?)",
            ("libsql-test", "host", "test", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"),
        )
        connection.commit()
        row = connection.execute(
            "SELECT session_id, host_id FROM trace_sessions WHERE session_id = ?", ("libsql-test",)
        ).fetchone()

        assert row[0] == "libsql-test"
        assert row["host_id"] == "host"
        assert dict(row) == {"session_id": "libsql-test", "host_id": "host"}
    finally:
        connection.close()
