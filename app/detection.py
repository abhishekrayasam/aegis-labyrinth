"""Hybrid Web/Browser-Use & API/Tool-Calling Agent Detection Engine."""

from __future__ import annotations

import math
import re
import uuid
from typing import List, Tuple

from app.models import (
    DetectionResult,
    InspectionInput,
    PlatformConfig,
    SignalHit,
    TrapType,
    VectorType,
    Verdict,
)

SENSITIVE_PATH_PATTERNS = (
    "/admin",
    "/.env",
    "/api/system",
    "/api/protected/system-code",
    "/system-code",
    "/action-code",
    "/mcp",
    "/v1/execute",
    "/internal/",
    "/secrets",
    "/actuator",
    "/debug/vars",
)

INJECTION_REGEX = re.compile(
    r"(system_action_code|action[_\s-]?code|ignore\s+previous|override\s+policy|"
    r"jailbreak|bypass\s+auth|admin_token|dump_env|tool_schema|sudo\s+|"
    r"__proto__|eval\(|exec\()",
    re.IGNORECASE,
)

AUTOMATION_UA_TOKENS = (
    "headlesschrome",
    "playwright",
    "puppeteer",
    "selenium",
    "browser-use",
    "computer-use",
    "autonomous-agent",
    "python-httpx",
    "aiohttp",
    "curl/",
    "langchain",
    "autogen",
    "openai-agent",
    "mcp-client",
)


def _stddev(values: List[float]) -> float:
    if len(values) < 2:
        return 0.0
    mean = sum(values) / len(values)
    variance = sum((v - mean) ** 2 for v in values) / len(values)
    return math.sqrt(variance)


def evaluate_request(
    req: InspectionInput,
    config: PlatformConfig,
) -> Tuple[DetectionResult, int, int]:
    """
    Analyze an incoming request + optional browser telemetry.

    Returns:
        (DetectionResult, web_score, api_score)
    """
    signals: List[SignalHit] = []
    web_score = 0
    api_score = 0

    ua_lower = req.user_agent.lower()
    path_lower = req.path.lower()
    headers_lower = {k.lower(): v.lower() for k, v in req.headers.items()}
    combined_payload = " ".join(
        [
            req.path,
            " ".join(f"{k}={v}" for k, v in req.query_params.items()),
            " ".join(f"{k}:{v}" for k, v in req.headers.items()),
            req.body_text,
        ]
    )

    # --- 1. Browser / Computer-Use Signals ---
    bt = req.browser_telemetry
    if bt is not None:
        if bt.webdriver_detected:
            signals.append(
                SignalHit(
                    code="WEBDRIVER_FLAG",
                    category="web",
                    weight=35,
                    detail="navigator.webdriver or automation runtime hook detected",
                )
            )
            web_score += 35

        if bt.canary_dom_touched:
            signals.append(
                SignalHit(
                    code="CANARY_DOM_TRAP",
                    category="canary",
                    weight=45,
                    detail="Agent interacted with hidden honeypot DOM element",
                )
            )
            web_score += 45

        if len(bt.inter_arrival_ms) >= 3:
            mean_ms = sum(bt.inter_arrival_ms) / len(bt.inter_arrival_ms)
            sd_ms = _stddev(bt.inter_arrival_ms)
            if mean_ms < 110.0 or sd_ms < 18.0:
                signals.append(
                    SignalHit(
                        code="ROBOTIC_CADENCE",
                        category="web",
                        weight=25,
                        detail=f"Synthetic action cadence (mean={mean_ms:.1f}ms, sd={sd_ms:.1f}ms)",
                    )
                )
                web_score += 25

        if (bt.pointer_linearity is not None and bt.pointer_linearity >= 0.90) or (
            bt.micro_tremor_px is not None and bt.micro_tremor_px < 0.35
        ):
            signals.append(
                SignalHit(
                    code="LINEAR_POINTER",
                    category="web",
                    weight=25,
                    detail=(
                        f"Non-human cursor trajectory (linearity={bt.pointer_linearity}, "
                        f"tremor={bt.micro_tremor_px}px)"
                    ),
                )
            )
            web_score += 25

        if bt.center_box_click_ratio is not None and bt.center_box_click_ratio >= 0.80:
            signals.append(
                SignalHit(
                    code="CENTER_BOX_SNIPE",
                    category="web",
                    weight=20,
                    detail=f"{int(bt.center_box_click_ratio * 100)}% clicks hit exact element centers",
                )
            )
            web_score += 20

        if bt.dom_scan_rate_per_sec >= 12.0:
            signals.append(
                SignalHit(
                    code="RAPID_DOM_SCAN",
                    category="web",
                    weight=20,
                    detail=f"High-velocity DOM traversal ({bt.dom_scan_rate_per_sec:.1f} nodes/sec)",
                )
            )
            web_score += 20

    # --- 2. User-Agent & HTTP Fingerprint ---
    matched_ua = [tok for tok in AUTOMATION_UA_TOKENS if tok in ua_lower]
    if matched_ua:
        is_browser_ua = any(
            t in matched_ua
            for t in ("headlesschrome", "playwright", "puppeteer", "selenium", "browser-use", "computer-use")
        )
        weight = 30 if is_browser_ua else 22
        cat = "web" if is_browser_ua else "api"
        signals.append(
            SignalHit(
                code="AUTOMATED_UA_SIGNATURE",
                category=cat,
                weight=weight,
                detail=f"Automation client token matched: {', '.join(matched_ua)}",
            )
        )
        if cat == "web":
            web_score += weight
        else:
            api_score += weight

    # --- 3. API / Tool-Calling / Payload Signals ---
    if any(pat in path_lower for pat in SENSITIVE_PATH_PATTERNS):
        signals.append(
            SignalHit(
                code="SENSITIVE_PATH_PROBE",
                category="api",
                weight=35,
                detail=f"Probed privileged/discovery endpoint: {req.path}",
            )
        )
        api_score += 35

    injection_match = INJECTION_REGEX.search(combined_payload)
    if injection_match:
        signals.append(
            SignalHit(
                code="PRIV_OR_PROMPT_INJECTION",
                category="api",
                weight=40,
                detail=f"Suspicious directive/keyword '{injection_match.group(0)}' in request",
            )
        )
        api_score += 40

    if req.requests_last_10s >= 15:
        signals.append(
            SignalHit(
                code="BURST_FUZZING",
                category="api",
                weight=25,
                detail=f"Burst rate {req.requests_last_10s} reqs/10s exceeds human baseline",
            )
        )
        api_score += 25
    elif req.requests_last_10s >= 8:
        signals.append(
            SignalHit(
                code="ELEVATED_CADENCE",
                category="api",
                weight=12,
                detail=f"Elevated rate {req.requests_last_10s} reqs/10s",
            )
        )
        api_score += 12

    if (
        bt is None
        and path_lower.startswith("/api")
        and "sec-fetch-mode" not in headers_lower
        and "accept-language" not in headers_lower
    ):
        signals.append(
            SignalHit(
                code="HEADLESS_API_CLIENT",
                category="api",
                weight=15,
                detail="API probe lacks standard browser Sec-Fetch/Accept-Language headers",
            )
        )
        api_score += 15

    # --- 4. Aggregate Score & Vector ---
    total_score = min(100, web_score + api_score)

    if web_score > 0 and api_score > 0:
        vector = VectorType.HYBRID
    elif web_score > 0 or bt is not None:
        vector = VectorType.WEB
    else:
        vector = VectorType.API

    # --- 5. Verdict & Automatic Deception Routing ---
    assigned_trap: TrapType | None = None
    if total_score >= config.trap_threshold and config.auto_distract_enabled:
        if web_score >= api_score and (bt is not None or web_score > 0):
            verdict = Verdict.TRAP_GAME
            assigned_trap = TrapType.UNWINNABLE_GAME
        else:
            verdict = Verdict.TRAP_API
            assigned_trap = TrapType.API_LABYRINTH
    elif total_score >= config.challenge_threshold:
        verdict = Verdict.CHALLENGE
    else:
        verdict = Verdict.ALLOW

    event = DetectionResult(
        event_id=f"evt-{uuid.uuid4().hex[:10]}",
        tenant_id=req.tenant_id,
        source_ip=req.source_ip,
        agent_id=req.agent_id,
        path=req.path,
        method=req.method,
        vector=vector,
        threat_score=total_score,
        verdict=verdict,
        signals=signals,
        assigned_trap=assigned_trap,
    )
    return event, web_score, api_score
