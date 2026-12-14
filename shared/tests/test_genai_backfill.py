import urllib.error

from scripts import regenerate_public_genai as backfill


def test_backfill_stops_after_provider_fallback(monkeypatch):
    monkeypatch.setattr(backfill, "request", lambda *args, **kwargs: {"analysis_mode": "rule_based", "model_name": None})
    counts = {"failed": 0, "quota_limited": False}

    assert backfill.regenerate("/analysis", "netwatch", counts) is False
    assert counts == {"failed": 1, "quota_limited": False, "stopped_on_fallback": True}


def test_backfill_marks_quota_limit_and_stops(monkeypatch):
    def reject(*args, **kwargs):
        raise urllib.error.HTTPError("https://example.invalid", 429, "quota", {}, None)

    monkeypatch.setattr(backfill, "request", reject)
    counts = {"failed": 0, "quota_limited": False}

    assert backfill.regenerate("/analysis", "calltrace", counts) is False
    assert counts == {"failed": 1, "quota_limited": True}


def test_backfill_skips_sessions_without_trace_reports(monkeypatch):
    def not_a_trace_session(*args, **kwargs):
        raise urllib.error.HTTPError("https://example.invalid", 404, "not found", {}, None)

    monkeypatch.setattr(backfill, "request", not_a_trace_session)
    counts = {"failed": 0, "skipped": 0, "quota_limited": False}

    assert backfill.regenerate("/analysis", "calltrace", counts) is True
    assert counts == {"failed": 0, "skipped": 1, "quota_limited": False}
