"""Signed async webhook dispatcher for SOC/SIEM/Slack alerting."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
from typing import Any, Dict, Tuple

import httpx

from app.config import settings
from app.models import DetectionResult, PlatformConfig, utc_now_iso

logger = logging.getLogger("aegis.webhooks")


def sign_payload(body_bytes: bytes, secret: str) -> str:
    digest = hmac.new(secret.encode("utf-8"), body_bytes, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


async def dispatch_detection_webhook(
    result: DetectionResult,
    config: PlatformConfig,
) -> Tuple[bool, str]:
    if not config.webhook_url:
        return False, "No webhook_url configured"

    payload: Dict[str, Any] = {
        "event": "agent.infiltration.trapped",
        "timestamp": utc_now_iso(),
        "tenant_id": result.tenant_id,
        "detection": result.model_dump(),
    }
    body_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "Aegis-Labyrinth-Webhook/1.0",
        "X-Aegis-Event": "agent.infiltration.trapped",
        "X-Aegis-Tenant": result.tenant_id,
    }
    if config.webhook_secret:
        headers["X-Aegis-Signature"] = sign_payload(body_bytes, config.webhook_secret)

    try:
        async with httpx.AsyncClient(timeout=settings.webhook_timeout_sec) as client:
            resp = await client.post(config.webhook_url, content=body_bytes, headers=headers)
        ok = 200 <= resp.status_code < 300
        return ok, f"HTTP {resp.status_code}"
    except Exception as exc:
        logger.warning("Webhook delivery failed: %s", exc)
        return False, str(exc)


async def send_test_webhook(tenant_id: str, config: PlatformConfig) -> Tuple[bool, str]:
    if not config.webhook_url:
        return False, "webhook_url is not configured"
    payload = {
        "event": "aegis.webhook.test",
        "timestamp": utc_now_iso(),
        "tenant_id": tenant_id,
        "message": "Aegis Labyrinth webhook connectivity test succeeded.",
    }
    body_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "X-Aegis-Event": "aegis.webhook.test",
        "X-Aegis-Tenant": tenant_id,
    }
    if config.webhook_secret:
        headers["X-Aegis-Signature"] = sign_payload(body_bytes, config.webhook_secret)

    try:
        async with httpx.AsyncClient(timeout=settings.webhook_timeout_sec) as client:
            resp = await client.post(config.webhook_url, content=body_bytes, headers=headers)
        return (200 <= resp.status_code < 300), f"HTTP {resp.status_code}"
    except Exception as exc:
        return False, str(exc)
