"""
Authentication and security dependencies for FastAPI endpoints.
"""

from fastapi import Security, HTTPException, status
from fastapi.security import APIKeyHeader, HTTPBearer, HTTPAuthorizationCredentials
from shared.api.config import settings

api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)
bearer_scheme = HTTPBearer(auto_error=False)

def verify_ingest_auth(
    api_key: str = Security(api_key_header),
    bearer_creds: HTTPAuthorizationCredentials = Security(bearer_scheme)
) -> bool:
    """
    Validates either the X-API-Key header or Bearer authorization token.
    """
    expected = settings.api_auth_token
    if not expected:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="API authentication is not configured.",
        )

    token = None
    if api_key:
        token = api_key
    elif bearer_creds:
        token = bearer_creds.credentials

    if not token or token != expected:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing authentication token for ingestion.",
            headers={"WWW-Authenticate": "Bearer"}
        )
    return True
