"""Authentication & multi-tenant authorization helpers."""

from __future__ import annotations

import hmac
from typing import Optional

from fastapi import Header, HTTPException, status

from app.config import settings
from app.models import Tenant
from app.store import PlatformStore


def extract_bearer_or_key(
    x_aegis_api_key: Optional[str] = None,
    authorization: Optional[str] = None,
) -> Optional[str]:
    if x_aegis_api_key and x_aegis_api_key.strip():
        return x_aegis_api_key.strip()
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()
        if token:
            return token
    return None


def authenticate_tenant_api_key(
    store: PlatformStore,
    x_aegis_api_key: Optional[str] = None,
    authorization: Optional[str] = None,
    allow_anonymous_default: bool = True,
) -> Tenant:
    raw_key = extract_bearer_or_key(x_aegis_api_key, authorization)
    if raw_key:
        tenant = store.verify_api_key(raw_key)
        if not tenant:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or revoked Aegis API key",
            )
        return tenant

    if allow_anonymous_default:
        default_tenant = store.get_tenant("default")
        if default_tenant:
            return default_tenant

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Missing X-Aegis-Api-Key or Bearer token",
    )


def verify_soc_admin_token(x_aegis_admin_token: Optional[str] = Header(default=None)) -> None:
    if not settings.require_soc_auth:
        return
    if not x_aegis_admin_token or not hmac.compare_digest(
        x_aegis_admin_token.strip(), settings.admin_token
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing X-Aegis-Admin-Token",
        )
