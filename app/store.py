"""Unified persistent PlatformStore backed by SQLite WAL."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from app.config import settings
from app.db import DatabaseRepository
from app.models import (
    ApiKeyCreatedResponse,
    ApiKeyRecord,
    AuditLogEntry,
    DetectionResult,
    PlatformConfig,
    Tenant,
    TrapSession,
)


class PlatformStore:
    """Multi-tenant persistent store for detection events, traps, policies, and keys."""

    def __init__(self, db_path: Optional[Path] = None) -> None:
        self.repo = DatabaseRepository(db_path or settings.db_path)

    def ping(self) -> bool:
        return self.repo.ping()

    # --- Config / Policy ---
    def get_config(self, tenant_id: str = "default") -> PlatformConfig:
        return self.repo.get_policy(tenant_id)

    def update_config(
        self, new_config: PlatformConfig, tenant_id: str = "default"
    ) -> PlatformConfig:
        return self.repo.update_policy(tenant_id, new_config)

    # --- Tenants & API Keys ---
    def create_tenant(
        self,
        name: str,
        slug: str,
        upstream_origin: Optional[str] = None,
        plan: str = "enterprise",
    ) -> Tuple[Tenant, ApiKeyCreatedResponse]:
        return self.repo.create_tenant(name, slug, upstream_origin, plan)

    def list_tenants(self) -> List[Tenant]:
        return self.repo.list_tenants()

    def get_tenant(self, tenant_id: str) -> Optional[Tenant]:
        return self.repo.get_tenant(tenant_id)

    def get_tenant_by_slug(self, slug: str) -> Optional[Tenant]:
        return self.repo.get_tenant_by_slug(slug)

    def update_tenant(self, tenant_id: str, **kwargs: Any) -> Optional[Tenant]:
        return self.repo.update_tenant(tenant_id, **kwargs)

    def create_api_key(self, tenant_id: str, label: str = "api-key") -> ApiKeyCreatedResponse:
        return self.repo.create_api_key(tenant_id, label)

    def list_api_keys(self, tenant_id: str) -> List[ApiKeyRecord]:
        return self.repo.list_api_keys(tenant_id)

    def revoke_api_key(self, tenant_id: str, key_id: str) -> bool:
        return self.repo.revoke_api_key(tenant_id, key_id)

    def verify_api_key(self, raw_key: str) -> Optional[Tenant]:
        return self.repo.verify_api_key(raw_key)

    # --- Events & Sessions ---
    def record_detection(self, result: DetectionResult) -> None:
        self.repo.record_detection(result)

    def upsert_session(self, session: TrapSession) -> None:
        self.repo.upsert_session(session)

    def get_session(self, session_id: str) -> Optional[TrapSession]:
        return self.repo.get_session(session_id)

    def list_sessions(
        self, tenant_id: Optional[str] = "default", limit: int = 30
    ) -> List[TrapSession]:
        return self.repo.list_sessions(tenant_id=tenant_id, limit=limit)

    def list_events(
        self, limit: int = 50, tenant_id: Optional[str] = "default"
    ) -> List[DetectionResult]:
        return self.repo.list_events(tenant_id=tenant_id, limit=limit)

    def summary_metrics(self, tenant_id: Optional[str] = "default") -> Dict[str, Any]:
        return self.repo.summary_metrics(tenant_id=tenant_id)

    def record_audit(self, tenant_id: str, actor: str, action: str, detail: str) -> None:
        self.repo.record_audit(tenant_id, actor, action, detail)

    def list_audit_logs(
        self, tenant_id: Optional[str] = "default", limit: int = 40
    ) -> List[AuditLogEntry]:
        return self.repo.list_audit_logs(tenant_id=tenant_id, limit=limit)

    def reset(self, tenant_id: Optional[str] = None) -> None:
        self.repo.reset_tenant_telemetry(tenant_id=tenant_id)
