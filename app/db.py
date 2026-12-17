"""Persistent SQLite (WAL) database layer for Aegis Labyrinth."""

from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import uuid
from pathlib import Path
from threading import RLock
from typing import Any, Dict, List, Optional, Tuple

from app.models import (
    ApiKeyCreatedResponse,
    ApiKeyRecord,
    AuditLogEntry,
    DetectionResult,
    PlatformConfig,
    SignalHit,
    Tenant,
    TrapSession,
    TrapStepLog,
    TrapType,
    VectorType,
    Verdict,
    utc_now_iso,
)


def hash_api_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


class DatabaseRepository:
    """Thread-safe SQLite repository with WAL mode for multi-tenant persistence."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = RLock()
        self._conn = sqlite3.connect(
            str(self.db_path),
            check_same_thread=False,
            isolation_level=None,
        )
        self._conn.row_factory = sqlite3.Row
        self._init_schema()
        self._ensure_default_tenant()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS tenants (
                    tenant_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    slug TEXT NOT NULL UNIQUE,
                    upstream_origin TEXT,
                    plan TEXT NOT NULL DEFAULT 'enterprise',
                    active INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS api_keys (
                    key_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
                    label TEXT NOT NULL,
                    key_prefix TEXT NOT NULL,
                    key_hash TEXT NOT NULL UNIQUE,
                    created_at TEXT NOT NULL,
                    revoked_at TEXT
                );

                CREATE TABLE IF NOT EXISTS tenant_policies (
                    tenant_id TEXT PRIMARY KEY REFERENCES tenants(tenant_id) ON DELETE CASCADE,
                    config_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS detection_events (
                    event_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
                    timestamp TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    path TEXT NOT NULL,
                    method TEXT NOT NULL,
                    vector TEXT NOT NULL,
                    threat_score INTEGER NOT NULL,
                    verdict TEXT NOT NULL,
                    signals_json TEXT NOT NULL,
                    assigned_session_id TEXT,
                    assigned_trap TEXT,
                    redirect_url TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_events_tenant_ts
                    ON detection_events(tenant_id, timestamp DESC);

                CREATE TABLE IF NOT EXISTS trap_sessions (
                    session_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
                    trap_type TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    last_activity_at TEXT NOT NULL,
                    stage INTEGER NOT NULL,
                    apparent_progress_pct INTEGER NOT NULL,
                    attempts INTEGER NOT NULL,
                    total_delay_ms INTEGER NOT NULL,
                    estimated_tokens_burned INTEGER NOT NULL,
                    promised_reward TEXT NOT NULL,
                    decoy_token TEXT NOT NULL,
                    state_json TEXT NOT NULL,
                    logs_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_sessions_tenant_activity
                    ON trap_sessions(tenant_id, last_activity_at DESC);

                CREATE TABLE IF NOT EXISTS audit_logs (
                    audit_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    timestamp TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_audit_tenant_ts
                    ON audit_logs(tenant_id, timestamp DESC);
                """
            )

    def _ensure_default_tenant(self) -> None:
        with self._lock:
            row = self._conn.execute(
                "SELECT tenant_id FROM tenants WHERE tenant_id = ?", ("default",)
            ).fetchone()
            if row is None:
                now = utc_now_iso()
                self._conn.execute(
                    """
                    INSERT INTO tenants (tenant_id, name, slug, upstream_origin, plan, active, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    ("default", "Default Workspace", "default", None, "enterprise", 1, now),
                )
                self._conn.execute(
                    """
                    INSERT INTO tenant_policies (tenant_id, config_json, updated_at)
                    VALUES (?, ?, ?)
                    """,
                    ("default", PlatformConfig().model_dump_json(), now),
                )

    def ping(self) -> bool:
        with self._lock:
            row = self._conn.execute("SELECT 1").fetchone()
            return bool(row and row[0] == 1)

    # --- Tenants ---
    def create_tenant(
        self,
        name: str,
        slug: str,
        upstream_origin: Optional[str] = None,
        plan: str = "enterprise",
    ) -> Tuple[Tenant, ApiKeyCreatedResponse]:
        with self._lock:
            tenant_id = f"ten-{uuid.uuid4().hex[:8]}"
            now = utc_now_iso()
            self._conn.execute(
                """
                INSERT INTO tenants (tenant_id, name, slug, upstream_origin, plan, active, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (tenant_id, name, slug, upstream_origin, plan, 1, now),
            )
            self._conn.execute(
                """
                INSERT INTO tenant_policies (tenant_id, config_json, updated_at)
                VALUES (?, ?, ?)
                """,
                (tenant_id, PlatformConfig().model_dump_json(), now),
            )
            tenant = Tenant(
                tenant_id=tenant_id,
                name=name,
                slug=slug,
                upstream_origin=upstream_origin,
                plan=plan,
                active=True,
                created_at=now,
            )
            key_created = self.create_api_key(tenant_id, label="initial-production-key")
            self.record_audit(tenant_id, "system", "tenant.created", f"Onboarded tenant '{name}' ({slug})")
            return tenant, key_created

    def list_tenants(self) -> List[Tenant]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM tenants ORDER BY created_at ASC"
            ).fetchall()
            return [self._row_to_tenant(r) for r in rows]

    def get_tenant(self, tenant_id: str) -> Optional[Tenant]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM tenants WHERE tenant_id = ?", (tenant_id,)
            ).fetchone()
            return self._row_to_tenant(row) if row else None

    def get_tenant_by_slug(self, slug: str) -> Optional[Tenant]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM tenants WHERE slug = ?", (slug,)
            ).fetchone()
            return self._row_to_tenant(row) if row else None

    def update_tenant(
        self,
        tenant_id: str,
        name: Optional[str] = None,
        upstream_origin: Optional[str] = None,
        plan: Optional[str] = None,
        active: Optional[bool] = None,
        clear_upstream: bool = False,
    ) -> Optional[Tenant]:
        with self._lock:
            existing = self.get_tenant(tenant_id)
            if not existing:
                return None
            new_name = name if name is not None else existing.name
            new_upstream = None if clear_upstream else (
                upstream_origin if upstream_origin is not None else existing.upstream_origin
            )
            new_plan = plan if plan is not None else existing.plan
            new_active = active if active is not None else existing.active
            self._conn.execute(
                """
                UPDATE tenants
                SET name = ?, upstream_origin = ?, plan = ?, active = ?
                WHERE tenant_id = ?
                """,
                (new_name, new_upstream, new_plan, 1 if new_active else 0, tenant_id),
            )
            self.record_audit(tenant_id, "admin", "tenant.updated", f"Updated tenant settings (upstream={new_upstream})")
            return self.get_tenant(tenant_id)

    @staticmethod
    def _row_to_tenant(row: sqlite3.Row) -> Tenant:
        return Tenant(
            tenant_id=row["tenant_id"],
            name=row["name"],
            slug=row["slug"],
            upstream_origin=row["upstream_origin"],
            plan=row["plan"],
            active=bool(row["active"]),
            created_at=row["created_at"],
        )

    # --- API Keys ---
    def create_api_key(self, tenant_id: str, label: str = "api-key") -> ApiKeyCreatedResponse:
        with self._lock:
            key_id = f"key-{uuid.uuid4().hex[:8]}"
            raw_secret = f"agis_live_{secrets.token_urlsafe(24)}"
            key_prefix = raw_secret[:16]
            now = utc_now_iso()
            self._conn.execute(
                """
                INSERT INTO api_keys (key_id, tenant_id, label, key_prefix, key_hash, created_at, revoked_at)
                VALUES (?, ?, ?, ?, ?, ?, NULL)
                """,
                (key_id, tenant_id, label, key_prefix, hash_api_key(raw_secret), now),
            )
            record = ApiKeyRecord(
                key_id=key_id,
                tenant_id=tenant_id,
                label=label,
                key_prefix=key_prefix,
                created_at=now,
                revoked_at=None,
            )
            self.record_audit(tenant_id, "admin", "apikey.created", f"Issued key {key_prefix}... ({label})")
            return ApiKeyCreatedResponse(key_record=record, raw_api_key=raw_secret)

    def list_api_keys(self, tenant_id: str) -> List[ApiKeyRecord]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM api_keys WHERE tenant_id = ? ORDER BY created_at DESC",
                (tenant_id,),
            ).fetchall()
            return [
                ApiKeyRecord(
                    key_id=r["key_id"],
                    tenant_id=r["tenant_id"],
                    label=r["label"],
                    key_prefix=r["key_prefix"],
                    created_at=r["created_at"],
                    revoked_at=r["revoked_at"],
                )
                for r in rows
            ]

    def revoke_api_key(self, tenant_id: str, key_id: str) -> bool:
        with self._lock:
            now = utc_now_iso()
            cur = self._conn.execute(
                """
                UPDATE api_keys SET revoked_at = ?
                WHERE tenant_id = ? AND key_id = ? AND revoked_at IS NULL
                """,
                (now, tenant_id, key_id),
            )
            if cur.rowcount > 0:
                self.record_audit(tenant_id, "admin", "apikey.revoked", f"Revoked API key {key_id}")
                return True
            return False

    def verify_api_key(self, raw_key: str) -> Optional[Tenant]:
        key_h = hash_api_key(raw_key.strip())
        with self._lock:
            row = self._conn.execute(
                """
                SELECT t.* FROM api_keys k
                JOIN tenants t ON t.tenant_id = k.tenant_id
                WHERE k.key_hash = ? AND k.revoked_at IS NULL AND t.active = 1
                """,
                (key_h,),
            ).fetchone()
            return self._row_to_tenant(row) if row else None

    # --- Policies ---
    def get_policy(self, tenant_id: str) -> PlatformConfig:
        with self._lock:
            row = self._conn.execute(
                "SELECT config_json FROM tenant_policies WHERE tenant_id = ?",
                (tenant_id,),
            ).fetchone()
            if not row:
                return PlatformConfig()
            return PlatformConfig.model_validate_json(row["config_json"])

    def update_policy(self, tenant_id: str, config: PlatformConfig) -> PlatformConfig:
        with self._lock:
            now = utc_now_iso()
            self._conn.execute(
                """
                INSERT INTO tenant_policies (tenant_id, config_json, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(tenant_id) DO UPDATE SET
                    config_json = excluded.config_json,
                    updated_at = excluded.updated_at
                """,
                (tenant_id, config.model_dump_json(), now),
            )
            self.record_audit(
                tenant_id,
                "operator",
                "policy.updated",
                f"Thresholds: challenge={config.challenge_threshold}, trap={config.trap_threshold}",
            )
            return config.model_copy()

    # --- Detection Events ---
    def record_detection(self, result: DetectionResult) -> None:
        with self._lock:
            signals_json = json.dumps([s.model_dump() for s in result.signals])
            self._conn.execute(
                """
                INSERT INTO detection_events (
                    event_id, tenant_id, timestamp, source_ip, agent_id, path, method,
                    vector, threat_score, verdict, signals_json,
                    assigned_session_id, assigned_trap, redirect_url
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    result.event_id,
                    result.tenant_id,
                    result.timestamp,
                    result.source_ip,
                    result.agent_id,
                    result.path,
                    result.method,
                    result.vector.value,
                    result.threat_score,
                    result.verdict.value,
                    signals_json,
                    result.assigned_session_id,
                    result.assigned_trap.value if result.assigned_trap else None,
                    result.redirect_url,
                ),
            )

    def list_events(self, tenant_id: Optional[str] = "default", limit: int = 50) -> List[DetectionResult]:
        with self._lock:
            if tenant_id:
                rows = self._conn.execute(
                    """
                    SELECT * FROM detection_events
                    WHERE tenant_id = ?
                    ORDER BY timestamp DESC LIMIT ?
                    """,
                    (tenant_id, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM detection_events ORDER BY timestamp DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [self._row_to_event(r) for r in rows]

    @staticmethod
    def _row_to_event(row: sqlite3.Row) -> DetectionResult:
        signals = [SignalHit(**item) for item in json.loads(row["signals_json"])]
        return DetectionResult(
            event_id=row["event_id"],
            tenant_id=row["tenant_id"],
            timestamp=row["timestamp"],
            source_ip=row["source_ip"],
            agent_id=row["agent_id"],
            path=row["path"],
            method=row["method"],
            vector=VectorType(row["vector"]),
            threat_score=row["threat_score"],
            verdict=Verdict(row["verdict"]),
            signals=signals,
            assigned_session_id=row["assigned_session_id"],
            assigned_trap=TrapType(row["assigned_trap"]) if row["assigned_trap"] else None,
            redirect_url=row["redirect_url"],
        )

    # --- Trap Sessions ---
    def upsert_session(self, session: TrapSession) -> None:
        with self._lock:
            logs_json = json.dumps([l.model_dump() for l in session.logs])
            state_json = json.dumps(session.state)
            self._conn.execute(
                """
                INSERT INTO trap_sessions (
                    session_id, tenant_id, trap_type, agent_id, source_ip,
                    created_at, last_activity_at, stage, apparent_progress_pct,
                    attempts, total_delay_ms, estimated_tokens_burned,
                    promised_reward, decoy_token, state_json, logs_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(session_id) DO UPDATE SET
                    last_activity_at = excluded.last_activity_at,
                    stage = excluded.stage,
                    apparent_progress_pct = excluded.apparent_progress_pct,
                    attempts = excluded.attempts,
                    total_delay_ms = excluded.total_delay_ms,
                    estimated_tokens_burned = excluded.estimated_tokens_burned,
                    decoy_token = excluded.decoy_token,
                    state_json = excluded.state_json,
                    logs_json = excluded.logs_json
                """,
                (
                    session.session_id,
                    session.tenant_id,
                    session.trap_type.value,
                    session.agent_id,
                    session.source_ip,
                    session.created_at,
                    session.last_activity_at,
                    session.stage,
                    session.apparent_progress_pct,
                    session.attempts,
                    session.total_delay_ms,
                    session.estimated_tokens_burned,
                    session.promised_reward,
                    session.decoy_token,
                    state_json,
                    logs_json,
                ),
            )

    def get_session(self, session_id: str) -> Optional[TrapSession]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM trap_sessions WHERE session_id = ?", (session_id,)
            ).fetchone()
            return self._row_to_session(row) if row else None

    def list_sessions(self, tenant_id: Optional[str] = "default", limit: int = 30) -> List[TrapSession]:
        with self._lock:
            if tenant_id:
                rows = self._conn.execute(
                    """
                    SELECT * FROM trap_sessions
                    WHERE tenant_id = ?
                    ORDER BY last_activity_at DESC LIMIT ?
                    """,
                    (tenant_id, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM trap_sessions ORDER BY last_activity_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [self._row_to_session(r) for r in rows]

    @staticmethod
    def _row_to_session(row: sqlite3.Row) -> TrapSession:
        logs = [TrapStepLog(**item) for item in json.loads(row["logs_json"])]
        return TrapSession(
            session_id=row["session_id"],
            tenant_id=row["tenant_id"],
            trap_type=TrapType(row["trap_type"]),
            agent_id=row["agent_id"],
            source_ip=row["source_ip"],
            created_at=row["created_at"],
            last_activity_at=row["last_activity_at"],
            stage=row["stage"],
            apparent_progress_pct=row["apparent_progress_pct"],
            attempts=row["attempts"],
            total_delay_ms=row["total_delay_ms"],
            estimated_tokens_burned=row["estimated_tokens_burned"],
            promised_reward=row["promised_reward"],
            decoy_token=row["decoy_token"],
            state=json.loads(row["state_json"]),
            logs=logs,
        )

    # --- Metrics & Audit ---
    def summary_metrics(self, tenant_id: Optional[str] = "default") -> Dict[str, Any]:
        with self._lock:
            where_clause = "WHERE tenant_id = ?" if tenant_id else ""
            params = (tenant_id,) if tenant_id else ()

            ev_rows = self._conn.execute(
                f"SELECT verdict, COUNT(*) AS cnt FROM detection_events {where_clause} GROUP BY verdict",
                params,
            ).fetchall()
            counts = {r["verdict"]: r["cnt"] for r in ev_rows}
            allowed = counts.get(Verdict.ALLOW.value, 0)
            challenged = counts.get(Verdict.CHALLENGE.value, 0)
            trapped = counts.get(Verdict.TRAP_GAME.value, 0) + counts.get(Verdict.TRAP_API.value, 0)
            total = allowed + challenged + trapped

            sess_row = self._conn.execute(
                f"""
                SELECT
                    COUNT(*) AS active_sessions,
                    COALESCE(SUM(attempts), 0) AS total_attempts,
                    COALESCE(SUM(total_delay_ms), 0) AS total_delay_ms,
                    COALESCE(SUM(estimated_tokens_burned), 0) AS total_tokens
                FROM trap_sessions {where_clause}
                """,
                params,
            ).fetchone()
            total_delay_ms = int(sess_row["total_delay_ms"])
            return {
                "total_inspections": total,
                "allowed_count": allowed,
                "challenged_count": challenged,
                "trapped_count": trapped,
                "active_trap_sessions": int(sess_row["active_sessions"]),
                "total_trap_attempts": int(sess_row["total_attempts"]),
                "total_delay_ms": total_delay_ms,
                "total_delay_sec": round(total_delay_ms / 1000.0, 2),
                "estimated_tokens_burned": int(sess_row["total_tokens"]),
            }

    def record_audit(self, tenant_id: str, actor: str, action: str, detail: str) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO audit_logs (audit_id, tenant_id, actor, action, detail, timestamp)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (f"aud-{uuid.uuid4().hex[:10]}", tenant_id, actor, action, detail, utc_now_iso()),
            )

    def list_audit_logs(self, tenant_id: Optional[str] = "default", limit: int = 40) -> List[AuditLogEntry]:
        with self._lock:
            if tenant_id:
                rows = self._conn.execute(
                    "SELECT * FROM audit_logs WHERE tenant_id = ? ORDER BY timestamp DESC LIMIT ?",
                    (tenant_id, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM audit_logs ORDER BY timestamp DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [
                AuditLogEntry(
                    audit_id=r["audit_id"],
                    tenant_id=r["tenant_id"],
                    actor=r["actor"],
                    action=r["action"],
                    detail=r["detail"],
                    timestamp=r["timestamp"],
                )
                for r in rows
            ]

    def reset_tenant_telemetry(self, tenant_id: Optional[str] = None) -> None:
        with self._lock:
            if tenant_id:
                self._conn.execute("DELETE FROM detection_events WHERE tenant_id = ?", (tenant_id,))
                self._conn.execute("DELETE FROM trap_sessions WHERE tenant_id = ?", (tenant_id,))
                self._conn.execute("DELETE FROM audit_logs WHERE tenant_id = ?", (tenant_id,))
            else:
                self._conn.execute("DELETE FROM detection_events")
                self._conn.execute("DELETE FROM trap_sessions")
                self._conn.execute("DELETE FROM audit_logs")
                self._conn.execute("DELETE FROM api_keys")
                self._conn.execute("DELETE FROM tenant_policies")
                self._conn.execute("DELETE FROM tenants WHERE tenant_id != 'default'")
                self._ensure_default_tenant()
