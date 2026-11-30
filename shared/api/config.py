"""
FastAPI application configuration and settings.
"""

import os
from pathlib import Path

try:
    from pydantic_settings import BaseSettings
except ImportError:
    try:
        from pydantic.v1 import BaseSettings
    except ImportError:
        from pydantic import BaseModel as BaseSettings

class Settings(BaseSettings):
    app_name: str = "Confluence Telemetry & RCA Engine"
    app_env: str = os.getenv("APP_ENV", "development")
    api_host: str = os.getenv("API_HOST", "0.0.0.0")
    api_port: int = int(os.getenv("API_PORT", "8000"))
    api_auth_token: str = os.getenv("API_AUTH_TOKEN", "confluence_dev_secret_token_12345")
    database_url: str = os.getenv("DATABASE_URL", "sqlite:///./confluence.db")
    db_retention_days: int = int(os.getenv("DB_RETENTION_DAYS", "14"))
    db_max_events: int = int(os.getenv("DB_MAX_EVENTS", "500000"))

    def get_db_file_path(self) -> str:
        if self.database_url.startswith("sqlite:///"):
            return self.database_url[len("sqlite:///"):]
        return "confluence.db"

settings = Settings()
