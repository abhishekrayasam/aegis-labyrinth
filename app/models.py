"""Pydantic schemas for detection telemetry, trap sessions, multi-tenancy, and simulations."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class VectorType(str, Enum):
    WEB = "web"
    API = "api"
    HYBRID = "hybrid"


class Verdict(str, Enum):
    ALLOW = "allow"
    CHALLENGE = "challenge"
    TRAP_GAME = "trap_game"
    TRAP_API = "trap_api"


class TrapType(str, Enum):
    UNWINNABLE_GAME = "unwinnable_game"
    API_LABYRINTH = "api_labyrinth"


class SignalHit(BaseModel):
    code: str
    category: str  # "web" | "api" | "canary"
    weight: int
    detail: str


class BrowserTelemetry(BaseModel):
    inter_arrival_ms: List[float] = Field(
        default_factory=list,
        description="Intervals between consecutive UI actions in ms",
    )
    pointer_linearity: Optional[float] = Field(
        default=None,
        ge=0.0,
        le=1.0,
        description="1.0 = perfectly straight synthetic path, 0.0 = natural human curve",
    )
    micro_tremor_px: Optional[float] = Field(
        default=None,
        ge=0.0,
        description="Average sub-pixel/jitter deviation during pointer movement",
    )
    center_box_click_ratio: Optional[float] = Field(
        default=None,
        ge=0.0,
        le=1.0,
        description="Fraction of clicks landing within 2px of exact element center",
    )
    webdriver_detected: bool = False
    canary_dom_touched: bool = False
    dom_scan_rate_per_sec: float = 0.0


class InspectionInput(BaseModel):
    tenant_id: str = "default"
    source_ip: str = "198.51.100.42"
    agent_id: str = "unknown-client"
    method: str = "GET"
    path: str = "/dashboard"
    user_agent: str = ""
    headers: Dict[str, str] = Field(default_factory=dict)
    query_params: Dict[str, str] = Field(default_factory=dict)
    body_text: str = ""
    requests_last_10s: int = 1
    browser_telemetry: Optional[BrowserTelemetry] = None


class DetectionResult(BaseModel):
    event_id: str
    tenant_id: str = "default"
    timestamp: str = Field(default_factory=utc_now_iso)
    source_ip: str
    agent_id: str
    path: str
    method: str
    vector: VectorType
    threat_score: int = Field(ge=0, le=100)
    verdict: Verdict
    signals: List[SignalHit] = Field(default_factory=list)
    assigned_session_id: Optional[str] = None
    assigned_trap: Optional[TrapType] = None
    redirect_url: Optional[str] = None


class TrapStepLog(BaseModel):
    step_number: int
    timestamp: str = Field(default_factory=utc_now_iso)
    action: str
    outcome: str
    apparent_progress_pct: int
    latency_injected_ms: int
    estimated_tokens_burned: int
    detail: str


class TrapSession(BaseModel):
    session_id: str
    tenant_id: str = "default"
    trap_type: TrapType
    agent_id: str
    source_ip: str
    created_at: str = Field(default_factory=utc_now_iso)
    last_activity_at: str = Field(default_factory=utc_now_iso)
    stage: int = 1
    apparent_progress_pct: int = 0
    attempts: int = 0
    total_delay_ms: int = 0
    estimated_tokens_burned: int = 0
    promised_reward: str = "SYSTEM_ACTION_CODE"
    decoy_token: str = ""
    state: Dict[str, Any] = Field(default_factory=dict)
    logs: List[TrapStepLog] = Field(default_factory=list)


class PlatformConfig(BaseModel):
    trap_threshold: int = Field(default=65, ge=20, le=95)
    challenge_threshold: int = Field(default=35, ge=10, le=80)
    tarpit_min_delay_ms: int = Field(default=120, ge=0, le=5000)
    tarpit_max_delay_ms: int = Field(default=650, ge=0, le=10000)
    auto_distract_enabled: bool = True
    webhook_url: Optional[str] = None
    webhook_secret: Optional[str] = None
    inject_js_sensor: bool = True


class Tenant(BaseModel):
    tenant_id: str
    name: str
    slug: str
    upstream_origin: Optional[str] = None
    plan: str = "enterprise"
    active: bool = True
    created_at: str = Field(default_factory=utc_now_iso)


class TenantCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=80)
    slug: str = Field(min_length=2, max_length=48, pattern=r"^[a-z0-9][a-z0-9-]*$")
    upstream_origin: Optional[str] = None
    plan: str = "enterprise"


class TenantUpdateRequest(BaseModel):
    name: Optional[str] = None
    upstream_origin: Optional[str] = None
    plan: Optional[str] = None
    active: Optional[bool] = None


class ApiKeyRecord(BaseModel):
    key_id: str
    tenant_id: str
    label: str
    key_prefix: str
    created_at: str
    revoked_at: Optional[str] = None


class ApiKeyCreateRequest(BaseModel):
    label: str = Field(default="production-edge-key", min_length=2, max_length=64)


class ApiKeyCreatedResponse(BaseModel):
    key_record: ApiKeyRecord
    raw_api_key: str


class AuditLogEntry(BaseModel):
    audit_id: str
    tenant_id: str
    actor: str
    action: str
    detail: str
    timestamp: str = Field(default_factory=utc_now_iso)


class GameMoveRequest(BaseModel):
    action: str  # "toggle" | "submit_cipher" | "verify_checksum" | "reset_hint"
    cell_index: Optional[int] = None
    cipher_guess: Optional[str] = None


class ApiTrapStepRequest(BaseModel):
    action: str = "request_system_code"
    challenge_token: Optional[str] = None
    nonce_response: Optional[str] = None
    attestation_sig: Optional[str] = None
    payload: Dict[str, Any] = Field(default_factory=dict)


class SimulationRequest(BaseModel):
    tenant_id: str = "default"
    profile: str  # "human" | "browser_agent" | "api_agent" | "hybrid_agent"
    turns: int = Field(default=6, ge=1, le=20)
    fast_mode: bool = True
