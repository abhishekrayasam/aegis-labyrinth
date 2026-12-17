"""SIEM Forensic Event Exporters (JSON, CSV, and ArcSight CEF)."""

from __future__ import annotations

import csv
import io
from typing import List

from app.models import DetectionResult


def export_events_csv(events: List[DetectionResult]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "event_id",
            "tenant_id",
            "timestamp",
            "source_ip",
            "agent_id",
            "method",
            "path",
            "vector",
            "threat_score",
            "verdict",
            "assigned_trap",
            "assigned_session_id",
            "signals",
        ]
    )
    for ev in events:
        writer.writerow(
            [
                ev.event_id,
                ev.tenant_id,
                ev.timestamp,
                ev.source_ip,
                ev.agent_id,
                ev.method,
                ev.path,
                ev.vector.value,
                ev.threat_score,
                ev.verdict.value,
                ev.assigned_trap.value if ev.assigned_trap else "",
                ev.assigned_session_id or "",
                ";".join(f"{s.code}(+{s.weight})" for s in ev.signals),
            ]
        )
    return buf.getvalue()


def _cef_escape(val: str) -> str:
    return val.replace("\\", "\\\\").replace("=", "\\=").replace("\n", " ").replace("\r", " ")


def export_events_cef(events: List[DetectionResult]) -> str:
    lines: List[str] = []
    for ev in events:
        severity = max(1, min(10, ev.threat_score // 10))
        sig_names = ",".join(s.code for s in ev.signals) or "NONE"
        ext = (
            f"src={_cef_escape(ev.source_ip)} "
            f"suser={_cef_escape(ev.agent_id)} "
            f"requestMethod={_cef_escape(ev.method)} "
            f"request={_cef_escape(ev.path)} "
            f"act={_cef_escape(ev.verdict.value)} "
            f"cs1Label=TenantID cs1={_cef_escape(ev.tenant_id)} "
            f"cs2Label=TrapSession cs2={_cef_escape(ev.assigned_session_id or 'none')} "
            f"cs3Label=Signals cs3={_cef_escape(sig_names)} "
            f"cn1Label=ThreatScore cn1={ev.threat_score}"
        )
        lines.append(
            f"CEF:0|AegisLabyrinth|DeceptionPlatform|2.0|{ev.verdict.value}|"
            f"Agent Infiltration Inspection ({ev.vector.value})|{severity}|{ext}"
        )
    return "\n".join(lines) + ("\n" if lines else "")
