"""
Reverse-Proxy Edge Protection Gateway.

Sits in front of a customer tenant's `upstream_origin` at `/edge/{tenant_slug}/{path}`.
Inspects real incoming traffic (and optional JS sensor telemetry), transparently
routes suspected AI agents into Vault-9 or the Phantom API Labyrinth, and proxies
legitimate traffic to the customer's origin while injecting the Aegis browser sensor
on HTML pages when enabled.
"""

from __future__ import annotations

import base64
import ipaddress
import json
from typing import Any, Dict, Optional
from urllib.parse import urlparse

import httpx
from fastapi import HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse

from app.config import settings
from app.models import BrowserTelemetry, InspectionInput, PlatformConfig, Tenant

HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "host",
        "content-length",
    }
)


def validate_upstream_origin(origin: str) -> str:
    parsed = urlparse(origin.strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise HTTPException(status_code=400, detail="upstream_origin must be a valid http/https URL")

    host = parsed.hostname or ""
    if not settings.allow_private_upstreams:
        try:
            ip = ipaddress.ip_address(host)
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                raise HTTPException(status_code=400, detail="Private/loopback upstreams are disabled")
        except ValueError:
            if host in ("localhost", "metadata.google.internal"):
                raise HTTPException(status_code=400, detail="Localhost/metadata upstreams are disabled")

    return origin.rstrip("/")


def extract_client_ip(request: Request) -> str:
    xff = request.headers.get("x-forwarded-for")
    if xff:
        return xff.split(",")[0].strip()
    return request.client.host if request.client else "127.0.0.1"


def decode_browser_telemetry(request: Request) -> Optional[BrowserTelemetry]:
    raw = request.headers.get("x-aegis-telemetry") or request.cookies.get("aegis_tlm")
    if not raw:
        return None
    try:
        padded = raw + "=" * (-len(raw) % 4)
        decoded = base64.urlsafe_b64decode(padded.encode("utf-8")).decode("utf-8")
        data = json.loads(decoded)
        return BrowserTelemetry.model_validate(data)
    except Exception:
        return None


def build_edge_inspection(
    request: Request,
    tenant: Tenant,
    upstream_path: str,
    body_bytes: bytes,
    observed_rate: int,
) -> InspectionInput:
    headers_dict = dict(request.headers)
    ua = headers_dict.get("user-agent", "")
    client_ip = extract_client_ip(request)
    return InspectionInput(
        tenant_id=tenant.tenant_id,
        source_ip=client_ip,
        agent_id=headers_dict.get("x-agent-id") or (ua[:40] if ua else f"ip-{client_ip}"),
        method=request.method,
        path=upstream_path,
        user_agent=ua,
        headers=headers_dict,
        query_params=dict(request.query_params),
        body_text=body_bytes[:8192].decode("utf-8", errors="ignore"),
        requests_last_10s=observed_rate,
        browser_telemetry=decode_browser_telemetry(request),
    )


async def forward_to_upstream(
    request: Request,
    tenant: Tenant,
    config: PlatformConfig,
    upstream_path: str,
    body_bytes: bytes,
    threat_score: int,
    verdict_value: str,
) -> Response:
    if not tenant.upstream_origin:
        return JSONResponse(
            {
                "status": "edge_allowed_no_upstream",
                "tenant": tenant.slug,
                "path": upstream_path,
                "threat_score": threat_score,
                "verdict": verdict_value,
                "note": "Configure tenant.upstream_origin to proxy traffic to your backend.",
            },
            status_code=200,
        )

    base = tenant.upstream_origin.rstrip("/")
    target_url = f"{base}{upstream_path}"
    if request.url.query:
        target_url = f"{target_url}?{request.url.query}"

    fwd_headers = {
        k: v for k, v in request.headers.items() if k.lower() not in HOP_BY_HOP_HEADERS
    }
    fwd_headers["x-forwarded-for"] = extract_client_ip(request)
    fwd_headers["x-aegis-tenant"] = tenant.slug
    fwd_headers["x-aegis-threat-score"] = str(threat_score)

    try:
        async with httpx.AsyncClient(
            timeout=settings.proxy_timeout_sec,
            follow_redirects=False,
        ) as client:
            upstream_resp = await client.request(
                method=request.method,
                url=target_url,
                headers=fwd_headers,
                content=body_bytes,
            )
    except httpx.RequestError as exc:
        return JSONResponse(
            {"detail": f"Upstream gateway unreachable: {exc}"},
            status_code=502,
        )

    resp_headers: Dict[str, str] = {
        k: v
        for k, v in upstream_resp.headers.items()
        if k.lower() not in HOP_BY_HOP_HEADERS
    }
    resp_headers["X-Aegis-Protected"] = "true"
    resp_headers["X-Aegis-Threat-Score"] = str(threat_score)
    resp_headers["X-Aegis-Verdict"] = verdict_value

    content_type = upstream_resp.headers.get("content-type", "")
    if config.inject_js_sensor and "text/html" in content_type.lower():
        html = upstream_resp.text
        snippet = (
            f'<script src="/sdk/aegis-sensor.js?tenant={tenant.slug}" defer></script>'
        )
        if "</body>" in html.lower():
            idx = html.lower().rfind("</body>")
            html = html[:idx] + snippet + html[idx:]
        else:
            html = html + snippet
        return HTMLResponse(content=html, status_code=upstream_resp.status_code, headers=resp_headers)

    return Response(
        content=upstream_resp.content,
        status_code=upstream_resp.status_code,
        headers=resp_headers,
        media_type=content_type or None,
    )
