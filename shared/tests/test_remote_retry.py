from shared.database.db import _RemoteConnection


class Cursor:
    description = [("value",)]

    def fetchone(self):
        return (7,)


class FlakyConnection:
    def __init__(self, fails_once=False):
        self.fails_once = fails_once
        self.closed = False
        self.calls = 0

    def execute(self, sql, parameters=()):
        self.calls += 1
        if self.fails_once:
            self.fails_once = False
            raise ValueError("Hrana: http error: connection closed before message completed")
        return Cursor()

    def executemany(self, sql, parameters):
        return self.execute(sql, parameters)

    def close(self):
        self.closed = True


def test_remote_read_reconnects_and_retries_once():
    stale = FlakyConnection(fails_once=True)
    fresh = FlakyConnection()
    connection = _RemoteConnection(stale, lambda: fresh)

    assert connection.execute("SELECT value").fetchone()[0] == 7
    assert stale.closed
    assert stale.calls == 1
    assert fresh.calls == 1


def test_remote_write_invalidates_but_does_not_repeat():
    stale = FlakyConnection(fails_once=True)
    fresh = FlakyConnection()
    connection = _RemoteConnection(stale, lambda: fresh)

    try:
        connection.execute("INSERT INTO t VALUES (?)", (7,))
    except ValueError as exc:
        assert "connection closed" in str(exc)
    else:
        raise AssertionError("ambiguous write must not be repeated")

    assert stale.closed
    assert fresh.calls == 0
    assert connection.execute("SELECT value").fetchone()[0] == 7
    assert fresh.calls == 1
