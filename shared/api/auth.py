"""
Authentication and security dependencies for FastAPI endpoints.
"""

import hmac

from fastapi import Security, HTTPException, status
from fastapi.security import APIKeyHeader, HTTPBearer, HTTPAuthorizationCredentials
from shared.api.config import settings

api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)
bearer_scheme = HTTPBearer(auto_error=False)

def _verify_token(expected: str, token: str, audience: str) -> bool:
    if not expected:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"{audience} authentication is not configured.",
        )
    if audience == "admin" and settings.api_auth_token and hmac.compare_digest(expected, settings.api_auth_token):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Admin and ingestion credentials must be different.",
        )
    if not token or not hmac.compare_digest(token, expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid or missing {audience} token.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return True


def _provided_token(api_key: str, bearer_creds: HTTPAuthorizationCredentials) -> str:
    if api_key:
        return api_key
    if bearer_creds:
        return bearer_creds.credentials
    return ""


def verify_ingest_auth(
    api_key: str = Security(api_key_header),
    bearer_creds: HTTPAuthorizationCredentials = Security(bearer_scheme)
) -> bool:
    """
    Validates either the X-API-Key header or Bearer authorization token.
    """
    return _verify_token(settings.api_auth_token, _provided_token(api_key, bearer_creds), "ingestion")


def verify_admin_auth(
    api_key: str = Security(api_key_header),
    bearer_creds: HTTPAuthorizationCredentials = Security(bearer_scheme),
) -> bool:
    """Authorize operator-only SecureOps evidence and actions with a separate key."""
    return _verify_token(settings.admin_auth_token, _provided_token(api_key, bearer_creds), "admin")


def has_ingest_access(
    api_key: str = Security(api_key_header),
    bearer_creds: HTTPAuthorizationCredentials = Security(bearer_scheme),
) -> bool:
    """Optional auth for read routes that expose private telemetry to operators."""
    token = _provided_token(api_key, bearer_creds)
    expected_tokens = [settings.api_auth_token, settings.admin_auth_token]
    return any(expected and token and hmac.compare_digest(token, expected) for expected in expected_tokens)
