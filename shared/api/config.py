"""
FastAPI application configuration and settings.
"""

from typing import Optional

try:
    from pydantic_settings import BaseSettings
except ImportError:
    try:
        from pydantic.v1 import BaseSettings
    except ImportError:
        from pydantic import BaseModel as BaseSettings

class Settings(BaseSettings):
    app_name: str = "Confluence Telemetry & RCA Engine"
    app_env: str = "development"
    api_host: str = "0.0.0.0"
    api_port: int = 8000
    api_auth_token: str = ""
    admin_auth_token: str = ""
    database_url: str = "sqlite:///./confluence.db"
    turso_auth_token: str = ""
    db_retention_days: int = 14
    db_max_events: int = 500000
    cisco_bgp_clear_csv: Optional[str] = None
    cisco_port_flap_csv: Optional[str] = None

    def get_db_file_path(self) -> str:
        if self.database_url.startswith("libsql://"):
            return self.database_url
        if self.database_url.startswith("sqlite:///"):
            return self.database_url[len("sqlite:///"):]
        return "confluence.db"

settings = Settings()
