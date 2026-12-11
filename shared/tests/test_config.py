from shared.api.config import Settings


def test_settings_read_current_environment(monkeypatch):
    monkeypatch.setenv("API_AUTH_TOKEN", "test-ingest")
    monkeypatch.setenv("ADMIN_AUTH_TOKEN", "test-admin")
    monkeypatch.setenv("DB_MAX_EVENTS", "1234")
    settings = Settings()
    assert settings.api_auth_token == "test-ingest"
    assert settings.admin_auth_token == "test-admin"
    assert settings.db_max_events == 1234
